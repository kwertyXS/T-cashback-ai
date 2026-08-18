"""Скачивание датасетов кейса «Кэшбэки» с MEGA.

Запуск:

    uv run dataset_install.py              # скачать всё, чего нет в data/
    uv run dataset_install.py cb.csv       # только конкретные файлы
    uv run dataset_install.py --force      # перекачать заново
    uv run dataset_install.py --check      # только проверить уже скачанное

Докачка поддерживается: при обрыве связи недокачанный кусок остаётся в файле
`<имя>.part`, и следующий запуск продолжит с того же места. Целостность
проверяется по MAC из самой ссылки MEGA, так что битый файл не будет принят
за целый.

Из зависимостей нужен только `pycryptodome` (HTTP берётся из стандартной
библиотеки).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import random
import struct
import sys
import time
import urllib.error
import urllib.request

if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
    # Консоль Windows по умолчанию в cp1251/cp866 — без этого кириллица в
    # выводе превращается в кракозябры.
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

try:
    from Crypto.Cipher import AES
    from Crypto.Util import Counter
except ImportError:  # pragma: no cover
    sys.exit("Нужен пакет pycryptodome:\n    uv add pycryptodome")

API_URL = "https://g.api.mega.co.nz/cs"

FILES = {
    "cb.csv": "https://mega.nz/file/4E80TBwL#GkUJmVgXlyGxiOlaEa5julPSD4t3t03caLVgQiiD9II",
    "validate.csv": "https://mega.nz/file/QNtmXSjK#ksEcxz2YJclROtSSTPXbf_ou0y3VjLQiQzftEKpx0tw",
    "dano.xlsx": "https://mega.nz/file/1Yl0hDpC#F8EF25y901sj8qNIat9_bqMlOMzWyTw_M07LTYrl3C8",
}

DEFAULT_DEST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")

BLOCK = 16              # размер блока AES
READ_SIZE = 1 << 20     # сколько читаем из сокета за раз
HTTP_TIMEOUT = 120


# --------------------------------------------------------------------------
# Разбор ссылки MEGA
# --------------------------------------------------------------------------

def b64_urldecode(data: str) -> bytes:
    data += "=" * (-len(data) % 4)
    return base64.b64decode(data.replace("-", "+").replace("_", "/"))


def str_to_a32(b: bytes) -> tuple[int, ...]:
    if len(b) % 4:
        b += b"\0" * (4 - len(b) % 4)
    return struct.unpack(f">{len(b) // 4}I", b)


def a32_to_str(a) -> bytes:
    return struct.pack(f">{len(a)}I", *a)


def parse_link(url: str) -> tuple[str, bytes, tuple[int, ...], tuple[int, int]]:
    """Ссылка -> (id файла, ключ AES, iv, ожидаемый MAC).

    В ключе из ссылки 8 слов: первые 4 XOR-ятся со вторыми 4 и дают ключ AES,
    слова 4-5 образуют nonce, слова 6-7 — контрольный MAC файла.
    """
    if "/file/" not in url or "#" not in url:
        raise ValueError(f"Не похоже на файловую ссылку MEGA: {url}")

    file_id, key_b64 = url.split("/file/", 1)[1].split("#", 1)
    fk = str_to_a32(b64_urldecode(key_b64))
    if len(fk) < 8:
        raise ValueError(f"Некорректный ключ в ссылке: {url}")

    key = a32_to_str((fk[0] ^ fk[4], fk[1] ^ fk[5], fk[2] ^ fk[6], fk[3] ^ fk[7]))
    iv = fk[4:6] + (0, 0)
    meta_mac = (fk[6], fk[7])
    return file_id, key, iv, meta_mac


def request_download_url(file_id: str) -> tuple[str, int]:
    """Спрашиваем у API прямую ссылку на файл. Она живёт недолго."""
    payload = json.dumps([{"a": "g", "g": 1, "p": file_id}]).encode()
    req = urllib.request.Request(
        f"{API_URL}?id={random.randint(0, 0xFFFFFFFF)}",
        data=payload,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
        answer = json.loads(resp.read())

    if isinstance(answer, int):
        raise RuntimeError(f"MEGA API вернул ошибку {answer}")
    info = answer[0]
    if isinstance(info, int):
        raise RuntimeError(f"MEGA API вернул ошибку {info}")
    return info["g"], int(info["s"])


# --------------------------------------------------------------------------
# Проверка целостности (MAC, как его считает сама MEGA)
# --------------------------------------------------------------------------

def iter_chunk_sizes(size: int):
    """Границы чанков MEGA: 128 КБ с ростом до 1 МБ, дальше по 1 МБ."""
    pos, step = 0, 0x20000
    while pos + step < size:
        yield pos, step
        pos += step
        if step < 0x100000:
            step += 0x20000
    if size:
        yield pos, size - pos


def compute_mac(path: str, key: bytes, iv: tuple[int, ...]) -> tuple[int, int]:
    """CBC-MAC по расшифрованному файлу — то же значение, что зашито в ссылку."""
    size = os.path.getsize(path)
    iv_str = a32_to_str((iv[0], iv[1], iv[0], iv[1]))
    mac_encryptor = AES.new(key, AES.MODE_CBC, b"\0" * BLOCK)
    mac_str = b"\0" * BLOCK

    with open(path, "rb") as f:
        for _, chunk_size in iter_chunk_sizes(size):
            chunk = f.read(chunk_size)
            encryptor = AES.new(key, AES.MODE_CBC, iv_str)

            blocks = [chunk[i:i + BLOCK] for i in range(0, len(chunk), BLOCK)] or [b""]
            last = blocks[-1]
            if len(last) % BLOCK:
                last += b"\0" * (BLOCK - len(last) % BLOCK)
            for block in blocks[:-1]:
                encryptor.encrypt(block)

            mac_str = mac_encryptor.encrypt(encryptor.encrypt(last))

    file_mac = str_to_a32(mac_str)
    return (file_mac[0] ^ file_mac[1], file_mac[2] ^ file_mac[3])


# --------------------------------------------------------------------------
# Загрузка
# --------------------------------------------------------------------------

def open_stream(url: str, start: int, size: int):
    """Поток с байта `start`. MEGA понимает и суффикс пути, и заголовок Range."""
    expected = size - start
    attempts = [
        (f"{url}/{start}-{size - 1}", {}),
        (url, {"Range": f"bytes={start}-{size - 1}"}),
    ]
    if start == 0:
        attempts.append((url, {}))

    errors = []
    for attempt_url, headers in attempts:
        try:
            resp = urllib.request.urlopen(
                urllib.request.Request(attempt_url, headers=headers), timeout=HTTP_TIMEOUT
            )
        except urllib.error.URLError as exc:
            errors.append(str(exc))
            continue

        length = resp.headers.get("Content-Length")
        if length is None or int(length) == expected:
            return resp
        errors.append(f"ожидали {expected} байт, сервер отдаёт {length}")
        resp.close()

    raise RuntimeError("не удалось запросить нужный диапазон: " + "; ".join(errors))


def human(size: float) -> str:
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} ТБ"


def download_once(url: str, dest: str, key: bytes, iv: tuple[int, ...], size: int) -> None:
    """Одна попытка: докачивает `dest`.part до конца."""
    part = dest + ".part"

    # Докачиваем только с границы блока AES — иначе не выставить счётчик
    start = os.path.getsize(part) if os.path.exists(part) else 0
    start -= start % BLOCK
    if start:
        with open(part, "r+b") as f:
            f.truncate(start)
        print(f"  докачиваю с {human(start)} ({start * 100 / size:.1f}%)")

    if start >= size:
        return

    counter = Counter.new(
        128, initial_value=(((iv[0] << 32) + iv[1]) << 64) + start // BLOCK
    )
    aes = AES.new(key, AES.MODE_CTR, counter=counter)

    done = start
    started_at = time.monotonic()
    last_print = 0.0

    resp = open_stream(url, start, size)
    try:
        with open(part, "ab") as f:
            while True:
                chunk = resp.read(READ_SIZE)
                if not chunk:
                    break
                f.write(aes.decrypt(chunk))
                done += len(chunk)

                now = time.monotonic()
                if now - last_print > 0.5:
                    speed = (done - start) / max(now - started_at, 1e-6)
                    eta = (size - done) / speed if speed else 0
                    print(
                        f"\r  {done * 100 / size:5.1f}%  {human(done)} / {human(size)}"
                        f"  {human(speed)}/с  осталось ~{eta:.0f} с   ",
                        end="",
                        flush=True,
                    )
                    last_print = now
    finally:
        resp.close()
        print()

    if done != size:
        raise RuntimeError(f"скачано {done} из {size} байт — соединение оборвалось")


def install_file(name: str, link: str, dest_dir: str, retries: int, verify: bool,
                 force: bool, check_only: bool) -> bool:
    path = os.path.join(dest_dir, name)
    file_id, key, iv, meta_mac = parse_link(link)

    if os.path.exists(path) and not force:
        if not verify:
            print(f"[=] {name}: уже на месте, пропускаю")
            return True
        print(f"[?] {name}: уже есть, проверяю целостность...")
        if compute_mac(path, key, iv) == meta_mac:
            print(f"[=] {name}: целый, пропускаю")
            return True
        if check_only:
            print(f"[!] {name}: MAC не совпал — файл повреждён")
            return False
        print(f"[!] {name}: MAC не совпал — файл битый, качаю заново")
        os.remove(path)

    if check_only:
        print(f"[!] {name}: файла нет")
        return False

    print(f"[+] {name}")
    for attempt in range(1, retries + 1):
        try:
            # Прямая ссылка протухает, поэтому запрашиваем её на каждой попытке
            url, size = request_download_url(file_id)
            download_once(url, path, key, iv, size)
            break
        except (urllib.error.URLError, RuntimeError, OSError) as exc:
            print(f"  попытка {attempt}/{retries} не удалась: {exc}")
            if attempt == retries:
                print(f"[x] {name}: не скачался, недокачанное осталось в {name}.part")
                return False
            pause = min(2 ** attempt, 30)
            print(f"  жду {pause} с и продолжаю с места обрыва...")
            time.sleep(pause)

    part = path + ".part"
    if verify:
        print("  проверяю целостность...")
        if compute_mac(part, key, iv) != meta_mac:
            print(f"[x] {name}: MAC не совпал, файл повреждён — удаляю")
            os.remove(part)
            return False

    os.replace(part, path)
    print(f"[v] {name}: готово, {human(os.path.getsize(path))}")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Скачивает датасеты кейса «Кэшбэки» с MEGA в папку data/."
    )
    parser.add_argument("names", nargs="*", metavar="FILE",
                        help=f"какие файлы скачать: {', '.join(FILES)} (по умолчанию все)")
    parser.add_argument("--dest", default=DEFAULT_DEST, help="куда класть (по умолчанию data/)")
    parser.add_argument("--force", action="store_true", help="перекачать, даже если файл есть")
    parser.add_argument("--check", action="store_true", help="только проверить, ничего не качать")
    parser.add_argument("--no-verify", action="store_true", help="не считать MAC")
    parser.add_argument("--retries", type=int, default=10, help="попыток на файл (по умолчанию 10)")
    args = parser.parse_args()

    names = args.names or list(FILES)
    unknown = [n for n in names if n not in FILES]
    if unknown:
        parser.error(f"неизвестные файлы: {', '.join(unknown)}. Доступны: {', '.join(FILES)}")

    os.makedirs(args.dest, exist_ok=True)
    print(f"Папка назначения: {args.dest}\n")

    failed = []
    for name in names:
        try:
            ok = install_file(
                name, FILES[name], args.dest, args.retries,
                verify=not args.no_verify, force=args.force, check_only=args.check,
            )
        except Exception as exc:  # noqa: BLE001 — до конца списка дойти важнее
            print(f"[x] {name}: {exc}")
            ok = False
        if not ok:
            failed.append(name)
        print()

    if failed:
        print("Не получилось:", ", ".join(failed))
        print("Запустите скрипт ещё раз — докачка продолжится с места обрыва.")
        return 1

    print("Все файлы на месте.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
