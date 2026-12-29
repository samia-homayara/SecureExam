
import secrets
import math
try:
    from .rsa import generate_prime, is_prime
except ImportError:
    from rsa import generate_prime, is_prime

# Generate a safe prime and a generator
def generate_parameters(bits=256):

    while True:
        q = generate_prime(bits - 1)
        p = 2 * q + 1

        if is_prime(p):
            break

    # Find a generator
    while True:
        g = secrets.randbelow(p - 3) + 2

        if pow(g, 2, p) != 1 and pow(g, q, p) != 1:
            break

    return p, g


# Generate ElGamal keys
def generate_keys(p, g):

    x = secrets.randbelow(p - 2) + 1
    y = pow(g, x, p)

    public_key = (p, g, y)
    private_key = x

    return public_key, private_key


# Extended Euclidean Algorithm
def extended_gcd(a, b):

    if b == 0:
        return a, 1, 0

    gcd, x1, y1 = extended_gcd(b, a % b)

    x = y1
    y = x1 - (a // b) * y1

    return gcd, x, y


# Sign a SHA-256 hash
def sign_hash(hash_hex, p, g, x):

    m = int(hash_hex, 16)

    while True:
        k = secrets.randbelow(p - 2) + 1

        if math.gcd(k, p - 1) == 1:
            break

    r = pow(g, k, p)

    gcd, inverse, _ = extended_gcd(k, p - 1)
    k_inverse = inverse % (p - 1)

    s = (k_inverse * (m - x * r)) % (p - 1)

    return r, s


# Verify the signature
def verify_signature(hash_hex, signature, p, g, y):

    r, s = signature

    if not (0 < r < p and 0 < s < p - 1):
        return False

    m = int(hash_hex, 16)

    left = pow(g, m, p)
    right = (pow(y, r, p) * pow(r, s, p)) % p

    return left == right
