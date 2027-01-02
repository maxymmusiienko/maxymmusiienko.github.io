---
title: "Four CTFs, Four Cryptography Lessons: A Walkthrough of Challenges from Recent Competitions"
date: 2026-12-14
tags: ["ctf", "writeup", "cryptography", "lattice", "lll", "mt19937", "rsa", "cryptanalysis", "zkp"]
math: true
---

Recently, I participated in four CTF competitions—**Platypwn 2026**, **Glacier CTF**, **NovaCTF**, and **niteCTF**. For this writeup, I picked one challenge from each event:

1. **Unholy Trinity** (*Platypwn 2026*) — a classic MITM-style scenario where the secret is recovered because the RSA modulus never wraps around.
2. **Twisted Vigenère** (*Glacier CTF 2026*) — a clear reminder of why you should never use Python's standard `random` module in cryptography (`gf2bv` vs. MT19937).
3. **L3W** (*NovaCTF 2026*) — a case where a brute-force LLL lattice reduction is the fastest and cleanest solution.
4. **One Bit Away** (*niteCTF 2026*) — a challenge hiding an LCG behind a discrete logarithm, where 91 consecutive states for a 90-bit modulus let us construct a lattice and apply LLL.

---

## 1. Unholy Trinity (Platypwn 2026): When the Modulus Does Nothing

### Challenge and Vulnerability

We are given an authentication server built on a zero-knowledge protocol. A user holds a public key $y = \text{pw}^e \bmod N$ (where $e = 17$ and the modulus $N$ is $2 \times 1337 = 2674$ bits) and must pass 16 rounds of verifying `pow(response, e, N) == (announcement * pow(pw_hash, chal, N)) % N`.

Here is the core part of the server code—admin key generation and the `login()` loop:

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
    # Checks length (NLEN bytes) and presence of [a-z], [A-Z], [0-9], special char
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

There are two flags hidden in this code, and both stem from simple modular arithmetic oversights:

1. **First flag (`FLAG0` — registration collision):** The server checks that `old_password != password`, yet computes the hash as $\text{pw}^e \bmod N$. It is enough to register two passwords $pw_1$ and $pw_2 = pw_1 + N$ (picking $pw_1$ so that both strings contain an uppercase letter, lowercase letter, digit, and special character)—their hashes modulo $N$ match, and the server prints `FLAG0`.
2. **Second flag (`FLAG1` — small exponent without modular wraparound):** Look at the sizes for the `admin` user:
   * The length of `admin_secret` is $19\text{ bytes} = 152\text{ bits}$.
   * After raising it to the power $e = 17$, the maximum bit length is:

$$152 \times 17 = 2584\text{ bits} < 2674\text{ bits (size of } N\text{)}$$

Since $\text{admin\_secret}^{17} < N$, the modulo $N$ operation **never wraps around**! And when attempting to log in as `admin`, the server kindly prints the public value: `Authenticating 'admin' with committed pw_hash ...`

### Solution

We grab `pw_hash` on the first login attempt as `admin`, take the ordinary integer 17th root, and then honestly pass all 16 rounds of the Guillou–Quisquater protocol knowing the secret $x = \text{admin\_secret}$:

```python
from pwn import *
import gmpy2
from Crypto.Util.number import long_to_bytes, bytes_to_long

io = remote("host", 1337)
io.recvuntil(b"Parameters: N=")
N = int(io.recvuntil(b",").strip(b","), 16)
e = 17

# 1. Leak admin's pw_hash during login attempt
io.sendlineafter(b"> ", b"2")
io.sendlineafter(b"Username: ", b"admin")
io.recvuntil(b"committed pw_hash ")
pw_hash = int(io.recvuntil(b"...").strip(b"."))

# Since x^17 < N, the modulus never wrapped — take the exact 17th integer root
x, exact = gmpy2.iroot(pw_hash, e)
assert exact, "Root is not exact!"

# Reconnect and authenticate honestly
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

## 2. Twisted Vigenère (Glacier CTF): Why `random` Is Not for Cryptography

### Challenge and Vulnerability

In this challenge, a Vigenère cipher (byte-wise XOR with a repeating `flag` key) is applied to a generated plaintext. Here is the encryption logic in `gen.py`:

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

At first glance, we know neither the key nor the plaintext `pt`. However, the author used Python's standard `random` module, which is backed by the Mersenne Twister (**MT19937**).

MT19937 is a completely linear generator over the finite field $\mathbb{F}_2$, whose internal state consists of **624 32-bit words** ($624 \times 32 = 19\,968\text{ bits} = 2496\text{ bytes}$). We are given $2536$ bytes of ciphertext—more than enough to recover the entire internal state.

Because both MT19937 and byte-wise XOR with the key are linear operations over $\mathbb{F}_2$, we can put all $624$ words of the generator state and the unknown flag bytes $k_0, \dots, k_{L-1}$ into a single linear system:

$$\text{pt}_i(\text{state}) \oplus k_{i \bmod L} = \text{ct}_i$$

### Solution

To avoid recomputing the symbolic output of MT19937 on every iteration, we extract all $2536$ symbolic keystream bytes **once** before the loop using the [`gf2bv`](https://github.com/maple3142/gf2bv) library. Then we iterate over candidate flag lengths $L$, fix the known prefix `gctf{` and closing brace `}`, and solve the linear system over $\mathbb{F}_2$:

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
    # Extract all 2536 symbolic bytes ONCE before the loop
    pt_bytes = []
    for _ in range(n_words):
        w = rng.getrandbits(32)
        for b_offset in range(4):
            pt_bytes.append(w[8 * b_offset : 8 * (b_offset + 1)])

    print(f"[+] MT19937 stream ready in {time.time() - t0:.2f} s", flush=True)

    for key_len in range(min_len, max_len + 1):
        t_iter = time.time()
        eqs = [key_vars[i] ^ prefix[i] for i in range(len(prefix))]
        eqs.append(key_vars[key_len - 1] ^ suffix[0])
        eqs.extend(key_vars[i] for i in range(key_len, max_len))

        # Add ciphertext equations
        eqs.extend(
            pt_bytes[i] ^ key_vars[i % key_len] ^ ct[i]
            for i in range(n_bytes)
        )

        sol = lin.solve_one(eqs)
        print(f"[*] len={key_len:2d} ({time.time() - t_iter:.2f} s)", flush=True)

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
        print(f"[+] Flag: {flag.decode()}")
```

---

## 3. L3W (NovaCTF): When the Direct Approach Works

### Challenge and Vulnerability

This challenge presents a classic **Learning With Errors (LWE)** instance: we are given a public matrix $A \in \mathbb{Z}_q^{m \times n}$ and a vector $\mathbf{b} = A\mathbf{s} + \mathbf{e} \pmod q$, where $\mathbf{s}$ is the secret vector and $\mathbf{e}$ is a small noise vector. The goal is to recover $\mathbf{s}$.

Let's look at the parameters in `challenge.py`:

```python
N = 15
Q = 1601
M = 30
B = 3
# s[i] in [-3, 3], e[i] in [-3, 3]
```

In real-world post-quantum cryptography, the dimension $n$ is in the hundreds (e.g., $512$ or $1024$), and the modulus $q$ is in the thousands or millions. Here we only have $n = 15$ unknowns, $m = 30$ equations (an overdetermined system), and a tiny range $[-3, 3]$ for both $\mathbf{s}$ and $\mathbf{e}$.

With parameters this small, there is no need for fancy algebraic attacks—direct lattice reduction via **LLL** solves this system in milliseconds.

### Solution (Kannan Embedding + LLL)

We construct the standard LWE lattice using **Kannan's embedding**. Since $A\mathbf{s} + \mathbf{e} - \mathbf{b} \equiv \mathbf{0} \pmod q$, there exists an integer vector $\mathbf{k} \in \mathbb{Z}^m$ such that:

$$q\mathbf{k} + A\mathbf{s} - \mathbf{b} = -\mathbf{e}$$

We write down a lattice basis of dimension $(m + n + 1) \times (m + n + 1)$ containing the short target vector $\mathbf{v}_{\text{target}} = (-\mathbf{e}, \mathbf{s}, 1)$:

$$M = \begin{pmatrix} q I_m & 0 & 0 \\ A^T & I_n & 0 \\ -\mathbf{b}^T & 0 & 1 \end{pmatrix}$$

Since all entries of $\mathbf{e}$ and $\mathbf{s}$ lie in $[-3, 3]$, the norm of $\mathbf{v}_{\text{target}}$ is tiny compared to the lattice determinant ($\det(M) = q^m = 1601^{30}$). LLL reliably brings it straight to the front:

```python
# SageMath solve script
from sage.all import *

N, Q, M, B = 15, 1601, 30, 3
A_mat = Matrix(ZZ, A)
b_vec = vector(ZZ, b)

# Build the Kannan block matrix (46 x 46)
L = block_matrix(ZZ, [
    [Q * identity_matrix(M), zero_matrix(M, N), zero_matrix(M, 1)],
    [A_mat.T,               identity_matrix(N), zero_matrix(N, 1)],
    [matrix(-b_vec),        zero_matrix(1, N), matrix([[1]])]
])

reduced = L.LLL()

for row in reduced:
    # Look for a row whose last coordinate is ±1
    if abs(row[-1]) == 1:
        sign = row[-1]
        e_rec = -sign * row[:M]
        s_rec = sign * row[M:M+N]
        if all(-B <= x <= B for x in s_rec) and all(-B <= x <= B for x in e_rec):
            print("[+] Secret s:", list(s_rec))
            break
```

---

## 4. One Bit Away (niteCTF): Finding a Lattice Where None Seems to Exist

### Challenge and Vulnerability

At first glance, this looks like a discrete logarithm problem modulo a 2048-bit prime $p$: we are given $91$ values $h_i = 2^{s_i} \bmod p$, where $s_i$ are consecutive states of a Linear Congruential Generator (LCG) with known parameters $a, b, n$:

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

Solving the discrete logarithm modulo a 2048-bit prime $p$ directly is out of the question. But look closely at the challenge title (**One Bit Away**) and the parameters:
* The generator modulus $n$ is **90 bits**.
* The number of given states in `hs` is **91** ($s_1, s_2, \dots, s_{91}$)—one more than the bit length of $n$!

The first step is to eliminate the affine shift $+b$ in the recurrence $s_{i+1} = a s_i + b \pmod n$. We make the substitution $x_i = s_i + c \bmod n$, where $c = b(a - 1)^{-1} \bmod n$. The sequence then turns into a pure geometric progression without a constant term:

$$x_i \equiv a^i x_0 \pmod n$$

Multiplying each $h_i$ by $g^c \bmod p$, we obtain $H_i = g^{x_i} \bmod p$, where the exponents $x_i \in [0, n)$ are exact integer representatives.

Now for the key idea: we build a lattice to find short integer coefficient vectors $\mathbf{v} = (v_1, \dots, v_{91}) \in \mathbb{Z}^{91}$ satisfying:

$$\sum_{i=1}^{91} v_i a^i \equiv 0 \pmod n$$

Because $x_i \equiv a^i x_0 \pmod n$, any such linear combination automatically cancels the sum of exponents modulo $n$, meaning that over the integers it equals some exact multiple of $n$:

$$\sum_{i=1}^{91} v_i x_i = m \cdot n$$

Since we have **91** variables for a 90-bit modulus $n$, **LLL** finds vectors $\mathbf{v}$ with very small entries ($v_i \in \{-1, 0, 1, 2\}$). And because $0 \le x_i < n$, the integer multiplier $m$ is also tiny ($\vert{}m\vert{} \le \sum \vert{}v_i\vert{}$)!

Moving this equation into the exponent modulo $p$:

$$\prod_{i=1}^{91} H_i^{v_i} \equiv g^{\sum_{i=1}^{91} v_i x_i} \equiv (g^n)^m \pmod p$$

Since $\vert{}m\vert{}$ does not exceed a few dozen, we instantly recover the exact value of $m$ by checking small powers $(g^n)^m$, obtaining an exact linear equation $\sum v_i x_i = m \cdot n$ **without** the modulus $n$.

### Solution

We collect 91 linearly independent equations from the short vectors produced by LLL, solve the linear system over $\mathbb{Q}$, recover $x_1$ and $s_1$, and step the LCG backward by one step to get $s_0$:

```python
from sage.all import *

def solve_lcg_dlp(p, g, n, a, b, hs):
    k_len = len(hs)
    Fp = GF(p)
    Zn = Zmod(n)

    # 1. Switch to geometric progression x_i = s_i + c (mod n)
    c = Integer(Zn(b) * Zn(a - 1)**(-1))
    g_c = Fp(g)**c
    Hs = [Fp(h) * g_c for h in hs]

    # 2. Build the lattice to find short vectors v: sum(v_i * a^(i+1)) == 0 (mod n)
    W = 2**100
    M = Matrix(ZZ, k_len + 1, k_len + 1)
    for i in range(k_len):
        M[i, i] = 1
        M[i, k_len] = Integer(Zn(a)**(i + 1)) * W
    M[k_len, k_len] = n * W

    L = M.LLL()
    short_vectors = [list(row[:k_len]) for row in L if row[k_len] == 0 and any(row[:k_len])]

    # 3. Lookup table of small powers (g^n)^m for fast recovery of m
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

    # 4. Gather 91 linearly independent equations over QQ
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

    # 5. Solve the system and recover s_0
    x_sol = Matrix(QQ, equations[:k_len]).solve_right(vector(QQ, rhs[:k_len]))
    x_1 = Integer(x_sol[0])
    s_1 = Integer(Zn(x_1 - c))
    s_0 = Integer(Zn(s_1 - b) * Zn(a)**(-1))
    return s_0
```

---

## Conclusion

These four challenges nicely illustrate key approaches to solving CTF crypto problems:

- **Check bounds and sizes** (*Unholy Trinity*): if an operation modulo $N$ does not actually wrap around $N$, the cryptographic hardness disappears.
- **Never use `random` for secrets or nonces** (*Twisted Vigenère*): the state of MT19937 is linear over $\mathbb{F}_2$ and can be recovered in seconds.
- **Evaluate the actual hardness of parameters** (*L3W*): before looking for exotic attacks, check whether standard LLL handles the dimension directly.
- **Look for hidden linearity** (*One Bit Away*): unlike classic LWE challenges where LLL is obvious, you often run into constructions where the reduction is hidden—learning to "spot the lattice" makes all the difference.
