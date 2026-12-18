import hashlib
import sys
from sha256 import sha256_bytes

# відстань Геммінга - кількість бітів, якими відрізняються два 256-бітні хеші 
def hamming_distance_hex(hex1, hex2):
    # XOR ставить одиниці тільки в тих бітових позиціях, де хеші різні
    xor_val = int(hex1, 16) ^ int(hex2, 16)
    # переводимо результат у двійковий рядок і рахуємо кількість одиниць
    return bin(xor_val).count("1")

def main():
    if len(sys.argv) != 2 or not sys.argv[1]:
        print("Використання: python3 avalanche.py <github_login>")
        sys.exit(1)

    login = sys.argv[1]
    login_bytes = login.encode("utf-8") # переводимо рядок логіна у послідовність байтів

    # початковий хеш незміненого логіна та звірка з еталоном
    base_hash = sha256_bytes(login_bytes)
    assert base_hash == hashlib.sha256(login_bytes).hexdigest(), "Помилка звірки базового хешу"

    # 8 бітових масок для почергової інверсії кожного біта першого байта
    masks = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80]
    diffs = [] # список для збереження кількості змінених бітів на кожній ітерації

    # виводимо вихідні параметри експерименту та шапку Markdown-таблиці
    print(f"GitHub-логін: `{login}`")
    print(f"Перший байт : `0x{login_bytes[0]:02x}` (`{chr(login_bytes[0])}`)")
    print(f"Початковий SHA-256: `{base_hash}`\n")

    print("| Маска | Змінений 1-й байт (hex) | Отриманий SHA-256 | Відмінних бітів (з 256) | Відмінність (%) |")
    print("| :---: | :---: | :--- | :---: | :---: |")

    for mask in masks:
        # щоразу починаємо з початкового логіна й інвертуємо один біт у першому байті
        modified = bytearray(login_bytes)
        modified[0] ^= mask # XOR із маскою перевертає рівно 1 біт у першому байті
        mod_bytes = bytes(modified)

        # рахуємо новий хеш своєю функцією і звіряємо його з hashlib
        mod_hash = sha256_bytes(mod_bytes)
        assert mod_hash == hashlib.sha256(mod_bytes).hexdigest(), f"Помилка звірки для маски {mask:02X}!"

        # рахуємо кількість відмінних бітів від початкового хешу та їх частку у відсотках
        diff_bits = hamming_distance_hex(base_hash, mod_hash)
        diffs.append(diff_bits)
        diff_pct = (diff_bits / 256) * 100

        print(f"| `{mask:02X}` | `0x{modified[0]:02x}` | `{mod_hash}` | {diff_bits} | {diff_pct:.2f}% |")

    # середнє значення змінених бітів за всі 8 спроб
    avg_bits = sum(diffs) / len(diffs)
    avg_pct = (avg_bits / 256) * 100
    print(f"\nСередня кількість змінених бітів за 8 спроб: {avg_bits:.2f} з 256 ({avg_pct:.2f}%)")

if __name__ == "__main__":
    main()