---
title: "Чотири CTF — чотири уроки криптографії: ділюсь оглядом задач з останніх CTF змагань"
date: 2026-12-14
tags: ["ctf", "writeup", "cryptography", "lattice", "lll", "mt19937", "rsa", "cryptanalysis", "zkp"]
math: true
---

Останнім часом я брав участь у чотирьох CTF-змаганнях — **Platypwn 2026**, **Glacier CTF**, **NovaCTF** та **niteCTF**. Для цього розбору я відібрав по одній задачі з кожного івенту:

1. **Unholy Trinity** (*Platypwn 2026*) — класичний MITM-сценарій, де секрет відновлюється через відсутність переповнення модуля в RSA.
2. **Twisted Vigenère** (*Glacier CTF 2026*) — наочне нагадування, чому не можна використовувати стандартний `random` із Python у криптографії (`gf2bv` проти MT19937).
3. **L3W** (*NovaCTF 2026*) — випадок, коли рішення «в лоб» через редукцію ґратки LLL є найшвидшим і найправильнішим.
4. **One Bit Away** (*niteCTF 2026*) — задача, де за дискретним логарифмом ховається LCG, а 91 послідовний стан для 90-бітного модуля дає змогу витягнути ґратку й застосувати LLL.

---

## 1. Unholy Trinity (Platypwn 2026): коли модуль не працює

### Умова та вразливість

Перед нами сервер автентифікації, побудований на базі протоколу з нульовим розголошенням. Учасник має публічний ключ $y = \text{pw}^e \bmod N$ (де $e = 17$, а модуль $N$ має розмір $2 \times 1337 = 2674$ біти) і повинен пройти 16 раундів перевірки `pow(response, e, N) == (announcement * pow(pw_hash, chal, N)) % N`.

Ось ключова частина серверного коду — генерація ключа адміна та цикл автентифікації `login()`:

```python
BITLEN = 1337
e = 17

def hash_pw(pw: bytes) -> int:
    return pow(b2l(pw), e, N)

admin_secret = get_random_bytes(19)
users["admin"] = hash_pw(admin_secret)

def register():
    username = input("Username: ").strip()
    password = bytes.fromhex(input("Password(hex): "))
    # Перевірка довжини (NLEN байтів) та наявності [a-z], [A-Z], [0-9], спецсимволу
    ...
    pw_hash = hash_pw(password)
    for old_username, old_password, old_pw_hash in audit_log:
        if old_password == password:
            return
        if pw_hash == old_pw_hash:
            print(flag0)

def login():
    username = input("Username: ").strip()
    pw_hash = users.get(username)
    ...
    print(f"Authenticating {username!r} with committed pw_hash {pw_hash}...")

    for rnd in range(ROUNDS):
        announcement = int(input("Announcement(hex): "), 16)
        chal = b2l(get_random_bytes(42)) % e
        print(f"Challenge: {chal}")
        response = int(input("Response(hex): "), 16)

        if pow(response, e, N) != (announcement * pow(pw_hash, chal, N)) % N:
            print("Invalid credentials.")
            return False

    if username == "admin":
        print(f"Here is your flag: {flag1}")
```

У цьому коді заховано два прапори, і обидва тримаються на одній математичній помилці:

1. **Перший прапор (`FLAG0` — колізія при реєстрації):** Сервер перевіряє, щоб `old_password != password`, але рахує хеш як $\text{pw}^e \bmod N$. Достатньо зареєструвати два паролі $pw_1$ і $pw_2 = pw_1 + N$ (підібравши $pw_1$ так, щоб обидва рядкові представлення містили велику/малу літеру, цифру та спецсимвол) — їхні хеші за модулем $N$ збігаються, і сервер віддає `FLAG0`.
2. **Другий прапор (`FLAG1` — мала експонента без переповнення модуля):** Погляньте на розміри чисел для користувача `admin`:
   * Довжина `admin_secret` становить $19\text{ байт} = 152\text{ біти}$.
   * Після піднесення до степеня $e = 17$ максимальний розмір числа дорівнює:

$$152 \times 17 = 2584\text{ біти} < 2674\text{ біти (розмір } N\text{)}$$

Оскільки $\text{admin\_secret}^{17} < N$, операція взяття за модулем $N$ **взагалі не спрацьовує**! А під час спроби входу під `admin` сервер люб'язно друкує публічне значення: `Authenticating 'admin' with committed pw_hash ...`

### Розв'язок

Отримуємо `pw_hash` при першому запиті на вхід за `admin`, беремо звичайний цілочисельний корінь 17-го степеня, а далі чесно проходимо всі 16 раундів протоколу Гійу — Кіскетера, знаючи секрет $x = \text{admin\_secret}$:

```python
from pwn import *
import gmpy2
from Crypto.Util.number import long_to_bytes, bytes_to_long

io = remote("host", 1337)
io.recvuntil(b"Parameters: N=")
N = int(io.recvuntil(b",").strip(b","), 16)
e = 17

# 1. Дізнаємося pw_hash адміна при спробі входу
io.sendlineafter(b"> ", b"2")
io.sendlineafter(b"Username: ", b"admin")
io.recvuntil(b"committed pw_hash ")
pw_hash = int(io.recvuntil(b"...").strip(b"."))

# Оскільки x^17 < N, модуль не спрацював — беремо цілий корінь 17-го степеня
x, exact = gmpy2.iroot(pw_hash, e)
assert exact, "Root is not exact!"

# Перепідключаємося і логінимося чесно
io.close()
io = remote("host", 1337)
io.sendlineafter(b"> ", b"2")
io.sendlineafter(b"Username: ", b"admin")

for rnd in range(16):
    r_rand = 123456789 + rnd
    announcement = pow(r_rand, e, N)
    io.sendlineafter(b"Announcement(hex): ", hex(announcement)[2:].encode())
    io.recvuntil(b"Challenge: ")
    chal = int(io.recvline().strip())
    response = (r_rand * pow(int(x), chal, N)) % N
    io.sendlineafter(b"Response(hex): ", hex(response)[2:].encode())

print(io.recvall().decode())
```

---

## 2. Twisted Vigenère (Glacier CTF): чому `random` — не для криптографії

### Умова та вразливість

У цій задачі шифр Віженера (побайтовий XOR із циклічним ключем `flag`) накладається на згенерований відкритий текст. Ось як виглядає реалізація шифрування у `gen.py`:

```python
class Vigenere:
    def __init__(self, key: bytes):
        self.key = np.frombuffer(key, dtype=np.uint8).copy()

    def encrypt(self, plaintext: bytes) -> bytes:
        keylen, = self.key.shape
        keystream = np.tile(self.key, (len(plaintext) + keylen - 1) // keylen)[:len(plaintext)]
        ct = np.frombuffer(plaintext, dtype=np.uint8) ^ keystream
        return ct.tobytes()

vigenere = Vigenere(flag)
pt = random.randbytes(2536)
ct = vigenere.encrypt(pt)
```

Здавалося б, ми не знаємо ані ключ, ані відкритий текст `pt`. Але автор використав стандартний модуль `random` із Python, під капотом якого працює вихор Мерсенна (**MT19937**).

MT19937 — це повністю лінійний генератор над скінченним полем $\mathbb{F}_2$, внутрішній стан якого описується **624 32-бітними словами** ($624 \times 32 = 19\,968\text{ біт} = 2496\text{ байт}$). Нам видали $2536$ байтів шифротексту — цього вистачає, щоб відновити внутрішній стан.

Оскільки і генератор MT19937, і побайтовий XOR із ключем є лінійними операціями над $\mathbb{F}_2$, ми можемо додати в одну систему рівнянь і $624$ слова стану генератора, і невідомі байти самого прапора $k_0, \dots, k_{L-1}$:

$$\text{pt}_i(\text{state}) \oplus k_{i \bmod L} = \text{ct}_i$$

### Розв'язок

Щоб не перераховувати символьний вихід MT19937 на кожній ітерації, витягуємо всі $2536$ символьних байтів потоку **один раз** до початку циклу за допомогою бібліотеки [`gf2bv`](https://github.com/maple3142/gf2bv). Далі перебираємо можливу довжину прапора $L$, одразу фіксуємо відомий префікс `gctf{` та закриваючу дужку `}`, і розв'язуємо лінійну систему над $\mathbb{F}_2$:

```python
import base64
import time
from gf2bv import LinearSystem
from gf2bv.crypto.mt import MT19937


def solve_ultra_fast(ct: bytes, min_len: int = 10, max_len: int = 70) -> bytes | None:
    n_bytes = len(ct)
    n_words = n_bytes // 4
    prefix = b"gctf{"
    suffix = b"}"

    t0 = time.time()
    lin = LinearSystem([32] * 624 + [8] * max_len)
    mt_state = lin.gens()[:624]
    key_vars = lin.gens()[624:]

    rng = MT19937(mt_state)
    # Витягуємо всі 2536 символьних байтів ОДИН раз до циклу
    pt_bytes = []
    for _ in range(n_words):
        w = rng.getrandbits(32)
        for b_offset in range(4):
            pt_bytes.append(w[8 * b_offset : 8 * (b_offset + 1)])

    print(f"[+] Потік MT19937 готовий за {time.time() - t0:.2f} с", flush=True)

    for key_len in range(min_len, max_len + 1):
        t_iter = time.time()
        eqs = [key_vars[i] ^ prefix[i] for i in range(len(prefix))]
        eqs.append(key_vars[key_len - 1] ^ suffix[0])
        eqs.extend(key_vars[i] for i in range(key_len, max_len))

        # Додаємо рівняння шифротексту
        eqs.extend(
            pt_bytes[i] ^ key_vars[i % key_len] ^ ct[i]
            for i in range(n_bytes)
        )

        sol = lin.solve_one(eqs)
        print(f"[*] len={key_len:2d} ({time.time() - t_iter:.2f} с)", flush=True)

        if sol is not None:
            recovered_key = bytes(sol[624 : 624 + key_len])
            if all(32 <= b < 127 for b in recovered_key):
                return recovered_key

    return None


if __name__ == "__main__":
    with open("output.txt", "r") as f:
        ciphertext = base64.b64decode("".join(f.read().split()))

    flag = solve_ultra_fast(ciphertext)
    if flag:
        print(f"[+] Прапор: {flag.decode()}")
```

---

## 3. L3W (NovaCTF): коли рішення «в лоб» працює

### Умова та вразливість

Задача пропонує класичну схему **Learning With Errors (LWE)**: дано публічну матрицю $A \in \mathbb{Z}_q^{m \times n}$ та вектор $\mathbf{b} = A\mathbf{s} + \mathbf{e} \pmod q$, де $\mathbf{s}$ — секретний вектор, а $\mathbf{e}$ — вектор малого шуму. Потрібно відновити $\mathbf{s}$.

Поглянемо на параметри з `challenge.py`:

```python
N = 15
Q = 1601
M = 30
B = 3
# s[i] in [-3, 3], e[i] in [-3, 3]
```

У реальній постквантовій криптографії розмірність $n$ становить сотні (наприклад, $512$ або $1024$), а модуль $q$ — тисячі або мільйони. Тут маємо лише $n = 15$ невідомих, $m = 30$ рівнянь (перевизначена система) і крихітний діапазон значень $[-3, 3]$ для обох векторів $\mathbf{s}$ та $\mathbf{e}$.

За таких параметрів не потрібно вигадувати складних алгебраїчних атак — редукція ґратки через **LLL** розв'язує цю систему «в лоб» за мілісекунди.

### Розв'язок (Kannan Embedding + LLL)

Побудуємо стандартну ґратку для LWE через **вбудовування Каннана (Kannan embedding)**. Оскільки $A\mathbf{s} + \mathbf{e} - \mathbf{b} \equiv \mathbf{0} \pmod q$, існує цілочисельний вектор $\mathbf{k} \in \mathbb{Z}^m$ такий, що:

$$q\mathbf{k} + A\mathbf{s} - \mathbf{b} = -\mathbf{e}$$

Запишемо базис ґратки розмірності $(m + n + 1) \times (m + n + 1)$, у якій міститься короткий цільовий вектор $\mathbf{v}_{\text{target}} = (-\mathbf{e}, \mathbf{s}, 1)$:

$$M = \begin{pmatrix} q I_m & 0 & 0 \\ A^T & I_n & 0 \\ -\mathbf{b}^T & 0 & 1 \end{pmatrix}$$

Оскільки всі координати $\mathbf{e}$ та $\mathbf{s}$ лежать у проміжку $[-3, 3]$, довжина вектора $\mathbf{v}_{\text{target}}$ мізерна порівняно з детермінантом ґратки ($\det(M) = q^m = 1601^{30}$). LLL гарантовано витягує його на перше місце:

```python
# SageMath solve script
from sage.all import *

N, Q, M, B = 15, 1601, 30, 3
A_mat = Matrix(ZZ, A)
b_vec = vector(ZZ, b)

# Будуємо блочну матрицю Каннана (46 x 46)
L = block_matrix(ZZ, [
    [Q * identity_matrix(M), zero_matrix(M, N), zero_matrix(M, 1)],
    [A_mat.T,               identity_matrix(N), zero_matrix(N, 1)],
    [matrix(-b_vec),        zero_matrix(1, N), matrix([[1]])]
])

reduced = L.LLL()

for row in reduced:
    # Шукаємо рядок, де остання координата дорівнює ±1
    if abs(row[-1]) == 1:
        sign = row[-1]
        e_rec = -sign * row[:M]
        s_rec = sign * row[M:M+N]
        if all(-B <= x <= B for x in s_rec) and all(-B <= x <= B for x in e_rec):
            print("[+] Secret s:", list(s_rec))
            break
```

---

## 4. One Bit Away (niteCTF): шукаємо ґратку там, де її не видно

### Умова та вразливість

На перший погляд перед нами задача про дискретний логарифм за 2048-бітним простим модулем $p$: нам дано $91$ значення $h_i = 2^{s_i} \bmod p$, де $s_i$ — послідовні стани лінійного конгруентного генератора (LCG) з відомими параметрами $a, b, n$:

```python
p = 22071430248910391178659812508340558852339047114677874606453681167209573010187196818515828535897347990435497986100303152527293054745203541433125047119175254496409703255972819029897926356853129044601431050680411056976187826113773865407170394595654466626596134045091116954493673139961813993928553219533811125312083402424394672637459878727232599264343483124203409133231675265097286997380359662691313641704860417858752539257282261343395498452451784981938621829800591911905018378271150374504271109311748629225843618127693293531699440092986851652543732677706759882482183276942850015277149895683441879325597338963281140299099  # 2048-bit prime
n = getPrime(90)
a = getRandomRange(2, n)
b = getRandomRange(2, n)
s0 = getPrime(90)
g = 2

def lcg(s):
    while True:
        s = (a*s+b) % n
        yield s

states = [next(generator) for i in range(91)]
hs = [pow(g, state, p) for state in states]
```

Розв'язати дискретний логарифм за 2048-бітним модулем $p$ напряму неможливо. Але придивіться до назви задачі (**One Bit Away**) і до параметрів:
* Модуль генератора $n$ має розмір **90 біт**.
* Кількість виданих станів у списку `hs` дорівнює **91** ($s_1, s_2, \dots, s_{91}$) — на один крок більше за бітову довжину $n$!

Перший крок — позбутися афінного зсуву $+b$ у рекурентній формулі $s_{i+1} = a s_i + b \pmod n$. Зробимо заміну змінної $x_i = s_i + c \bmod n$, де $c = b(a - 1)^{-1} \bmod n$. Тоді послідовність перетворюється на чисту геометричну прогресію без вільного члена:

$$x_i \equiv a^i x_0 \pmod n$$

Помноживши кожне $h_i$ на $g^c \bmod p$, ми отримуємо значення $H_i = g^{x_i} \bmod p$, де показники $x_i \in [0, n)$ є точними цілими представниками.

Тепер головна ідея: побудуємо ґратку, щоб знайти короткі цілочисельні вектори коефіцієнтів $\mathbf{v} = (v_1, \dots, v_{91}) \in \mathbb{Z}^{91}$, для яких виконується:

$$\sum_{i=1}^{91} v_i a^i \equiv 0 \pmod n$$

Оскільки $x_i \equiv a^i x_0 \pmod n$, така лінійна комбінація автоматично обнуляє суму показників за модулем $n$, а отже в цілих числах вона дорівнює деякому цілому кратному $n$:

$$\sum_{i=1}^{91} v_i x_i = m \cdot n$$

Оскільки у нас **91** змінна при 90-бітному модулі $n$, алгоритм **LLL** знаходить вектори $\mathbf{v}$ із зовсім маленькими координатами ($v_i \in \{-1, 0, 1, 2\}$). А через те, що $0 \le x_i < n$, цілий коефіцієнт $m$ також виявляється крихітним ($|m| \le \sum |v_i|$)!

Переносимо це рівняння в показник степеня по модулю $p$:

$$\prod_{i=1}^{91} H_i^{v_i} \equiv g^{\sum_{i=1}^{91} v_i x_i} \equiv (g^n)^m \pmod p$$

Оскільки $|m|$ не перевищує кількох десятків, ми миттєво знаходимо точне значення $m$ перебором малих степенів $(g^n)^m$ і отримуємо точне лінійне рівняння $\sum v_i x_i = m \cdot n$ вже **без** модуля $n$.

### Розв'язок

Збираємо 91 лінійно незалежне рівняння з коротких векторів редукції LLL, розв'язуємо систему над $\mathbb{Q}$, знаходимо $x_1$, відновлюємо $s_1$ і робимо один крок LCG назад, щоб отримати $s_0$:

```python
from sage.all import *

def solve_lcg_dlp(p, g, n, a, b, hs):
    k_len = len(hs)
    Fp = GF(p)
    Zn = Zmod(n)

    # 1. Переходимо до геометричної прогресії x_i = s_i + c (mod n)
    c = Integer(Zn(b) * Zn(a - 1)**(-1))
    g_c = Fp(g)**c
    Hs = [Fp(h) * g_c for h in hs]

    # 2. Будуємо решітку для пошуку коротких векторів v: sum(v_i * a^(i+1)) == 0 (mod n)
    W = 2**100
    M = Matrix(ZZ, k_len + 1, k_len + 1)
    for i in range(k_len):
        M[i, i] = 1
        M[i, k_len] = Integer(Zn(a)**(i + 1)) * W
    M[k_len, k_len] = n * W

    L = M.LLL()
    short_vectors = [list(row[:k_len]) for row in L if row[k_len] == 0 and any(row[:k_len])]

    # 3. Таблиця малих степенів (g^n)^m для швидкого пошуку m
    gn = Fp(g)**n
    gn_inv = gn**(-1)
    max_m = max(sum(abs(x) for x in v) for v in short_vectors) + 5

    baby_steps = {Fp(1): 0}
    curr_pos, curr_neg = Fp(1), Fp(1)
    for m in range(1, max_m + 1):
        curr_pos *= gn
        curr_neg *= gn_inv
        baby_steps[curr_pos] = m
        baby_steps[curr_neg] = -m

    # 4. Набираємо 91 лінійно незалежне рівняння над QQ
    equations, rhs = [], []
    for v in short_vectors:
        target = Fp(1)
        for i in range(k_len):
            if v[i] != 0:
                target *= Hs[i]**v[i]

        if target in baby_steps:
            equations.append(v)
            rhs.append(baby_steps[target] * n)

        if len(equations) >= k_len and Matrix(QQ, equations).rank() == k_len:
            break

    # 5. Розв'язуємо систему та відновлюємо s_0
    x_sol = Matrix(QQ, equations[:k_len]).solve_right(vector(QQ, rhs[:k_len]))
    x_1 = Integer(x_sol[0])
    s_1 = Integer(Zn(x_1 - c))
    s_0 = Integer(Zn(s_1 - b) * Zn(a)**(-1))
    return s_0
```

---

## Підсумок

Ці чотири задачі чудово ілюструють ключові підходи до розв'язання CTF-задач:

- **Перевіряйте межі та розмірності** (*Unholy Trinity*): якщо операція за модулем $N$ насправді не переповнює $N$, криптографічна стійкість зникає.
- **Ніколи не використовуйте `random` для генерації секретів або нонсів** (*Twisted Vigenère*): стан MT19937 лінійний над $\mathbb{F}_2$ і відновлюється за лічені секунди.
- **Оцінюйте реальну складність параметрів** (*L3W*): перш ніж шукати екзотичні атаки, перевірте, чи не бере цю розмірність стандартний LLL.
- **Шукайте приховану лінійність** (*One Bit Away*): на відміну від класичних задач на LWE, де застосування LLL очевидне, часто трапляються конструкції, в яких редукція прихована — тут важливо вміти «побачити ґратку».
