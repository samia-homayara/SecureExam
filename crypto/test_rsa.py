
from rsa import generate_rsa_keys, is_prime

public_key, private_key = generate_rsa_keys(256)

n, e = public_key
d, p, q = private_key

print("RSA Key Generation Successful!")
print("Public Key generated:", True)
print("Private Key generated:", True)
print("p is prime:", is_prime(p))
print("q is prime:", is_prime(q))
print("RSA modulus size:", n.bit_length(), "bits")
