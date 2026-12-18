import hashlib
import os
import shutil
import subprocess
from sha256 import format_block_hex, get_first_padded_block, pad_message, sha256_file

def reference_sha256(path):
    # якщо в системі (Git Bash / Linux) доступна утиліта sha256sum - звіряємо з нею
    if shutil.which("sha256sum"):
        # замінюємо зворотні слеші Windows на /, щоб sha256sum не додавав \ на початку виводу
        out = subprocess.check_output(["sha256sum", path.replace("\\", "/")], text=True)
        return out.split()[0].lstrip("\\"), "sha256sum"

    # запасний варіант - стандартна бібліотека hashlib
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest(), "hashlib"

def main():
    # створюємо папку для тестових файлів, якщо вона ще не існує
    os.makedirs("test_files", exist_ok=True)

    # перевірка файлу abc (3 байти без переносу рядка)
    abc_path = os.path.join("test_files", "abc.bin")
    # запис у двійковому режимі гарантує відсутність зайвого переносу рядка
    with open(abc_path, "wb") as f:
        f.write(b"abc")

    # обчислюємо хеш власною реалізацією, еталоном та беремо перший блок після доповнення
    abc_custom = sha256_file(abc_path)
    abc_ref, ref_tool = reference_sha256(abc_path)
    abc_block = get_first_padded_block(abc_path)

    print("Перевірка файлу 'abc' (3 байти)")
    print(f"Власна реалізація : {abc_custom}")
    print(f"Еталон ({ref_tool:9s}): {abc_ref}")
    print(f"Збіг              : {abc_custom == abc_ref}")
    print("\nПерший 64-байтовий блок після доповнення:")
    print(format_block_hex(abc_block))

    # граничні випадки: порожній файл та 55, 56, 64 повторів 'a' без переносу рядка
    edge_cases = [
        ("empty.bin", b""),
        ("a55.bin", b"a" * 55),
        ("a56.bin", b"a" * 56),
        ("a64.bin", b"a" * 64),
    ]

    print("\nГраничні випадки:\n")
    print(f"| Довжина файлу (байтів) | Кількість блоків (64 Б) | Хеш власної програми | Хеш еталонної утиліти (`{ref_tool}`) | Збіг |")
    print("| :---: | :---: | :--- | :--- | :---: |")

    # прапорець загального результату всіх перевірок
    all_ok = abc_custom == abc_ref

    for filename, content in edge_cases:
        path = os.path.join("test_files", filename)
        # створюємо тестовий файл потрібної довжини у байтах
        with open(path, "wb") as f:
            f.write(content)

        # рахуємо хеш своєю програмою та еталонною утилітою
        custom_hash = sha256_file(path)
        ref_hash, _ = reference_sha256(path)
        # кількість 64-байтових блоків після доповнення
        blocks_count = len(pad_message(content)) // 64
        match = custom_hash == ref_hash
        all_ok = all_ok and match

        # друкуємо рядок таблиці для поточного граничного випадку
        print(f"| {len(content)} | {blocks_count} | `{custom_hash}` | `{ref_hash}` | {'OK' if match else 'FAIL'} |")

    print(f"\nУсі перевірки пройдено: {all_ok}")

if __name__ == "__main__":
    main()