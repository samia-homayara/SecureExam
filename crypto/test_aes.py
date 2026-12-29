
from aes import generate_aes_key, encrypt_file, decrypt_file, calculate_hash

print("AES-GCM Test")

# Original exam paper
paper = b"This is a sample SecureExam question paper."

# Generate AES key
key = generate_aes_key()
print("AES-256 key generated:", len(key) == 32)

# Calculate original hash
original_hash = calculate_hash(paper)

# Encrypt paper
encrypted = encrypt_file(paper, key)
print("Encryption successful:", encrypted != paper)

# Decrypt paper
decrypted = decrypt_file(encrypted, key)
print("Decryption successful:", decrypted == paper)

# Verify hash
decrypted_hash = calculate_hash(decrypted)
print("Hash verification:", original_hash == decrypted_hash)
