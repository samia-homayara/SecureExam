
import hashlib
import secrets
from Crypto.Cipher import AES


# Generate a fresh AES-256 key
def generate_aes_key():
    return secrets.token_bytes(32)


# Generate SHA-256 hash
def calculate_hash(data):
    return hashlib.sha256(data).hexdigest()


# Encrypt exam paper using AES-GCM
def encrypt_file(data, key):

    nonce = secrets.token_bytes(12)

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    ciphertext, tag = cipher.encrypt_and_digest(data)

    return nonce + tag + ciphertext


# Decrypt exam paper using AES-GCM
def decrypt_file(encrypted_data, key):

    nonce = encrypted_data[:12]
    tag = encrypted_data[12:28]
    ciphertext = encrypted_data[28:]

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    decrypted_data = cipher.decrypt_and_verify(ciphertext, tag)

    return decrypted_data
