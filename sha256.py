import os
import sys

# маска для обмеження значень до 32-бітного беззнакового цілого
MASK32 = 0xFFFFFFFF

# початкові значення хешу H0..H7
# перші 32 біти дробових частин квадратних коренів перших 8 простих чисел: 2..19
INITIAL_HASH = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)

# 64 раундові константи K0..K63
# перші 32 біти дробових частин кубічних коренів перших 64 простих чисел: 2..311
K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


# базові побітові операції SHA-256 (FIPS 180-4)

def rotr(x, n):
    # циклічний зсув 32-бітного слова вправо на n бітів
    return ((x >> n) | (x << (32 - n))) & MASK32

def shr(x, n):
    # логічний зсув вправо на n бітів
    return x >> n

def ch(x, y, z):
    # функція вибору (choose)
    # біт x вибирає біт із y (якщо 1) або із z (якщо 0)
    return (x & y) ^ ((~x & MASK32) & z) # інверсію ~x обрізаємо маскою, бо в Python цілі числа мають довільну довжину

def maj(x, y, z):
    # функція більшості (majority)
    # дає 1, якщо серед бітів x, y, z є мінімум дві одиниці
    return (x & y) ^ (x & z) ^ (y & z)

def big_sigma0(x):
    # велика сигма 0 для перемішування змінної a в раундах стиснення
    return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)

def big_sigma1(x):
    # велика сигма 1 для перемішування змінної e в раундах стиснення
    return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)

def small_sigma0(x):
    # мала сигма 0 - при розширенні розкладу повідомлення W
    return rotr(x, 7) ^ rotr(x, 18) ^ shr(x, 3)

def small_sigma1(x):
    # мала сигма 1 - при розширенні розкладу повідомлення W
    return rotr(x, 17) ^ rotr(x, 19) ^ shr(x, 10)


# padding та стиснення одного 64-байтового блоку

def pad_tail(tail, total_len):
    # доповнення хвоста повідомлення до кратності 64 байтам (512 бітам):
    # 1) додаємо байт 0x80 - одиничний біт і сім нулів;
    # 2) дописуємо нульові байти 0x00, поки довжина mod 64 не стане рівною 56;
    # 3) додаємо 64-бітну довжину всього повідомлення в бітах (big-endian)
    padded = bytearray(tail)
    padded.append(0x80)  
    # залишаємо рівно 8 вільних байтів у кінці останнього 64-байтового блоку під довжину
    while len(padded) % 64 != 56:
        padded.append(0x00)
    bit_len = total_len * 8   
    padded.extend(bit_len.to_bytes(8, byteorder="big"))
    return bytes(padded)

def pad_message(data):
    # доповнення цілого повідомлення, яке вже повністю лежить у пам'яті
    return pad_tail(data, len(data))

def compress_block(block, state):
    # розбиваємо 64-байтовий блок на 16 32-бітних слів W[0..15]
    w = [int.from_bytes(block[i:i + 4], byteorder="big") for i in range(0, 64, 4)]

    # розширюємо розклад повідомлення до 64 слів W[16..63]
    for t in range(16, 64):
        s0 = small_sigma0(w[t - 15])
        s1 = small_sigma1(w[t - 2])
        w.append((w[t - 16] + s0 + w[t - 7] + s1) & MASK32)

    # ініціалізуємо робочі змінні поточним станом хешу
    a, b, c, d, e, f, g, h = state

    # 64 раунди функції стиснення
    for t in range(64):
        # обчислюємо два проміжні значення поточного раунду
        t1 = (h + big_sigma1(e) + ch(e, f, g) + K[t] + w[t]) & MASK32
        t2 = (big_sigma0(a) + maj(a, b, c)) & MASK32

        # зсуваємо робочі змінні на одну позицію, а в 'a' та 'e' записуємо оновлені значення
        h = g
        g = f
        f = e
        e = (d + t1) & MASK32
        d = c
        c = b
        b = a
        a = (t1 + t2) & MASK32

    # додаємо результат раундів до попереднього стану за модулем 2^32
    return [
        (state[0] + a) & MASK32,
        (state[1] + b) & MASK32,
        (state[2] + c) & MASK32,
        (state[3] + d) & MASK32,
        (state[4] + e) & MASK32,
        (state[5] + f) & MASK32,
        (state[6] + g) & MASK32,
        (state[7] + h) & MASK32,
    ]


# хешування байтів і файлів

def sha256_bytes(data):
    # доповнюємо повідомлення і копіюємо початковий стан H0..H7
    padded = pad_message(data)
    state = list(INITIAL_HASH)

    # послідовно пропускаємо кожен 64-байтовий блок через функцію стиснення
    for i in range(0, len(padded), 64):
        state = compress_block(padded[i:i + 64], state)

    # склеюємо 8 слів по 8 hex-символів з ведучими нулями у 64-символьний рядок
    return "".join(f"{val:08x}" for val in state)

def sha256_file(path, chunk_size=65536):
    # читаємо файл у двійковому режимі 
    state = list(INITIAL_HASH)
    buffer = bytearray() # буфер для накопичення прочитаних байтів до повних блоків
    total_len = 0 # лічильник загальної довжини файлу в байтах

    with open(path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break  
            total_len += len(chunk)
            buffer.extend(chunk)

            # обробляємо всі повні 64-байтові блоки, що накопичилися в буфері
            full_len = (len(buffer) // 64) * 64
            for i in range(0, full_len, 64):
                state = compress_block(bytes(buffer[i:i + 64]), state)
            # прибираємо оброблені байти, залишаючи в буфері лише неповний хвіст
            del buffer[:full_len]

    # доповнюємо залишок та обробляємо 1 або 2 останні блоки
    final_padded = pad_tail(bytes(buffer), total_len)
    for i in range(0, len(final_padded), 64):
        state = compress_block(final_padded[i:i + 64], state)

    # формуємо підсумковий хеш із 64 шістнадцяткових символів
    return "".join(f"{val:08x}" for val in state)

def get_first_padded_block(path):
    # повертає перший 64-байтовий блок файлу після доповнення
    total_len = os.path.getsize(path) # повний розмір файлу потрібен для поля довжини в padding
    with open(path, "rb") as f:
        head = f.read(64)

    # якщо файл коротший за 64 байти - доповнення потрапляє вже в перший блок
    if total_len < 64:
        return pad_tail(head, total_len)[:64]
    
    # якщо файл >= 64 байтів, перші 64 байти після доповнення не змінюються
    return head

def format_block_hex(block):
    # форматування 64-байтового блоку у 4 рядки по 16 байтів
    lines = []

    for offset in range(0, 64, 16):
        # переводимо кожен байт у 2 hex-цифри і додаємо зміщення на початку рядка (00, 10, 20, 30)
        row = " ".join(f"{b:02x}" for b in block[offset:offset + 16])
        lines.append(f"{offset:02x}: {row}")

    return "\n".join(lines)


def main():
    args = sys.argv[1:]
    if not args or len(args) > 2:
        print("Використання:")
        print("  python3 sha256.py <файл>")
        print("  python3 sha256.py --show-block <файл>")
        sys.exit(1)

    # перевіряємо, чи передано прапорець --show-block для виведення першого блоку після padding
    show_block = False
    if args[0] == "--show-block":
        if len(args) != 2:
            print("Помилка: вкажіть шлях до файлу після --show-block.", file=sys.stderr)
            sys.exit(1)
        show_block = True
        file_path = args[1]
    else:
        file_path = args[0]

    try:
        # обчислюємо й виводимо SHA-256 файлу
        digest = sha256_file(file_path)
        print(digest)
        if show_block:
            block = get_first_padded_block(file_path)
            print("\nПерший 64-байтовий блок після доповнення:")
            print(format_block_hex(block))
    except FileNotFoundError:
        print(f"Помилка: файл '{file_path}' не знайдено.", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()