
import secrets
import math
import hashlib


# Miller-Rabin primality test
def is_prime(n, k=10):

    if n < 2:
        return False

    if n in (2, 3):
        return True

    if n % 2 == 0:
        return False

    d = n - 1
    r = 0

    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)

        if x == 1 or x == n - 1:
            continue

        for _ in range(r - 1):
            x = pow(x, 2, n)

            if x == n - 1:
                break
        else:
            return False

    return True


# Generate prime number
def generate_prime(bits=1024):

    while True:
        candidate = secrets.randbits(bits)
        candidate |= (1 << (bits - 1)) | 1

        if is_prime(candidate):
            return candidate


# Extended Euclidean Algorithm
def extended_gcd(a, b):

    if b == 0:
        return a, 1, 0

    gcd, x1, y1 = extended_gcd(b, a % b)

    return gcd, y1, x1 - (a // b) * y1


# Modular inverse
def mod_inverse(e, phi):

    gcd, x, _ = extended_gcd(e, phi)

    if gcd != 1:
        raise ValueError("Modular inverse does not exist")

    return x % phi


# Generate RSA keys
def generate_rsa_keys(bits=1024):

    e = 65537

    while True:
        p = generate_prime(bits)
        q = generate_prime(bits)

        if p == q:
            continue

        phi = (p - 1) * (q - 1)

        if math.gcd(e, phi) == 1:
            break

    n = p * q
    d = mod_inverse(e, phi)

    return (n, e), (d, p, q)


# SHA-256 Mask Generation Function
def mgf1(seed, length):

    output = b""
    counter = 0

    while len(output) < length:

        c = counter.to_bytes(4, "big")
        output += hashlib.sha256(seed + c).digest()
        counter += 1

    return output[:length]


# XOR two byte strings
def xor_bytes(a, b):

    return bytes(x ^ y for x, y in zip(a, b))


# RSA-OAEP encryption
def rsa_encrypt_bytes(data, public_key):

    n, e = public_key

    k = (n.bit_length() + 7) // 8
    h_len = 32

    if len(data) > k - 2 * h_len - 2:
        raise ValueError("Message is too long for RSA-OAEP")

    l_hash = hashlib.sha256(b"").digest()

    ps = b"\x00" * (k - len(data) - 2 * h_len - 2)

    db = l_hash + ps + b"\x01" + data

    seed = secrets.token_bytes(h_len)

    db_mask = mgf1(seed, k - h_len - 1)
    masked_db = xor_bytes(db, db_mask)

    seed_mask = mgf1(masked_db, h_len)
    masked_seed = xor_bytes(seed, seed_mask)

    encoded = b"\x00" + masked_seed + masked_db

    message = int.from_bytes(encoded, "big")

    ciphertext = pow(message, e, n)

    return ciphertext


# RSA-OAEP decryption using CRT
def rsa_decrypt_bytes_crt(ciphertext, private_key):

    d, p, q = private_key

    n = p * q
    k = (n.bit_length() + 7) // 8
    h_len = 32

    dp = d % (p - 1)
    dq = d % (q - 1)

    m1 = pow(ciphertext, dp, p)
    m2 = pow(ciphertext, dq, q)

    q_inverse = mod_inverse(q, p)
    h = (q_inverse * (m1 - m2)) % p

    message = m2 + h * q

    encoded = message.to_bytes(k, "big")

    if encoded[0] != 0:
        raise ValueError("Invalid RSA-OAEP data")

    masked_seed = encoded[1:1 + h_len]
    masked_db = encoded[1 + h_len:]

    seed_mask = mgf1(masked_db, h_len)
    seed = xor_bytes(masked_seed, seed_mask)

    db_mask = mgf1(seed, k - h_len - 1)
    db = xor_bytes(masked_db, db_mask)

    l_hash = hashlib.sha256(b"").digest()

    if db[:h_len] != l_hash:
        raise ValueError("RSA-OAEP verification failed")

    rest = db[h_len:]
    separator = rest.find(b"\x01")

    if separator == -1 or any(rest[:separator]):
        raise ValueError("Invalid RSA-OAEP padding")

    return rest[separator + 1:]
