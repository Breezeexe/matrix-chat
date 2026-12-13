"""Показать историю чата по ключу комнаты, не меняя базу."""
import argparse
import os
import sqlite3
import sys
from base64 import b64decode
from getpass import getpass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def explain(key, sender, nonce, packet, plain):
    """Учебная проверка вычислений после успешной аутентификации AESGCM."""
    data, tag = packet[:-16], packet[-16:]
    aad = sender.encode()
    print(f"\n1. Данные из SQLite после декодирования Base64 (hex)")
    print(f"   nonce = {nonce.hex(' ')}")
    print(f"   AAD   = {aad.hex(' ')}  ({sender!r})")
    print(f"   C     = {data.hex(' ')}  ({len(data)} байт)")
    print(f"   Тег   = {tag.hex(' ')}  (последние 16 байт записи)")

    # GCM с 12-байтовым nonce: J0 = nonce || 1, данные начинаются со счётчика 2.
    j0 = nonce + (1).to_bytes(4, "big")
    print("\n2. Проверка целостности и отправителя (AAD)")
    print(f"   J0 = nonce || 00000001 = {j0.hex()}")
    print(f"   Длины AAD и C в битах: {len(aad) * 8} и {len(data) * 8}")
    # Повторяем только исходное вычисление для тех же проверенных байтов.
    computed = AESGCM(key).encrypt(nonce, plain, aad)[-16:]
    print("   T = AES(K, J0) XOR GHASH(H, AAD, C)")
    print(f"   Вычислено: {computed.hex()}")
    print(f"   В записи:  {tag.hex()}")
    if computed != tag:
        sys.exit("Теги различаются.")
    print("   Теги совпадают. Данные прошли проверку.")

    print("\n3. Расшифрование по блокам: P = C XOR AES(K, счётчик)")
    # ECB здесь нужен только как операция AES над отдельным счётчиком.
    aes = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    result = bytearray()
    for offset in range(0, len(data), 16):
        i = offset // 16 + 1
        counter = nonce + (i + 1).to_bytes(4, "big")
        block = data[offset:offset + 16]
        stream = aes.update(counter)[:len(block)]
        decoded = bytes(c ^ s for c, s in zip(block, stream))
        result.extend(decoded)
        print(f"\n   Блок {i} • счётчик = {counter.hex(' ')}")
        print(f"   Шифротекст   {block.hex(' ')}")
        print(f"   XOR гамма    {stream.hex(' ')}")
        print(f"   = результат  {decoded.hex(' ')}")
        if i == 1:
            print(f"   Первый байт: {block[0]:08b} XOR {stream[0]:08b} = {decoded[0]:08b}")
    if result != plain:
        sys.exit("Результат не совпал с AESGCM.")
    print("\n4. Все блоки совпали с AESGCM. Объединяем байты и читаем UTF-8:")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--steps", nargs="?", const=-1, type=int, metavar="ID",
                        help="показать вычисления для последнего сообщения или указанного ID")
    args = parser.parse_args()
    path = Path(os.getenv("CHAT_DB", Path(__file__).with_name("chat.sqlite3")))
    try:
        key = b64decode(getpass("Ключ комнаты: ").strip(), validate=True)
    except ValueError:
        sys.exit("Ключ должен быть в формате Base64.")
    if len(key) != 32:
        sys.exit("Нужен ключ комнаты длиной 32 байта.")

    aes = AESGCM(key)
    errors = 0
    count = 0
    with sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True) as db:
        query = "SELECT id, sender, nonce, ciphertext FROM messages"
        if args.steps is None:
            rows = db.execute(query + " ORDER BY id")
        elif args.steps == -1:
            rows = db.execute(query + " ORDER BY id DESC LIMIT 1")
        else:
            rows = db.execute(query + " WHERE id=?", (args.steps,))
        for number, sender, nonce, ciphertext in rows:
            count += 1
            try:
                # Клиент привязывает сообщение к имени отправителя через additionalData.
                iv = b64decode(nonce, validate=True)
                packet = b64decode(ciphertext, validate=True)
                if len(iv) != 12 or len(packet) <= 16:
                    raise ValueError
                plain = aes.decrypt(iv, packet, sender.encode())
                text = plain.decode()
            except (InvalidTag, ValueError):
                errors += 1
                continue
            if args.steps is not None:
                explain(key, sender, iv, packet, plain)
            print(f"{number} | {sender}: {text!r}")
    if not count:
        if args.steps not in (None, -1):
            sys.exit("Сообщение с таким ID не найдено.")
        print("История пока пуста.")
    if errors:
        sys.exit(f"Не расшифровано: {errors} из {count}. Неверный ключ или повреждены данные.")


if __name__ == "__main__":
    try:
        main()
    except sqlite3.Error as error:
        sys.exit(f"Ошибка чтения базы: {error}")
