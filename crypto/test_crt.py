
from rsa import generate_rsa_keys, rsa_encrypt_bytes, rsa_decrypt_bytes_crt
import secrets

print("RSA-OAEP and CRT Test")

# Generate RSA key pair
public_key, private_key = generate_rsa_keys(1024)

print("RSA key generation successful!")

# Generate a 32-byte AES key
aes_key = secrets.token_bytes(32)

# Encrypt AES key using RSA-OAEP
encrypted_key = rsa_encrypt_bytes(aes_key, public_key)

print("RSA-OAEP encryption successful!")

# Decrypt AES key using CRT
decrypted_key = rsa_decrypt_bytes_crt(encrypted_key, private_key)

print("CRT decryption successful!")

# Compare original and decrypted keys
print("Keys match:", aes_key == decrypted_key)
