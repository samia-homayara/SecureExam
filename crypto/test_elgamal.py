
import hashlib
from elgamal import (
    generate_parameters,
    generate_keys,
    sign_hash,
    verify_signature
)

# Generate parameters
p, g = generate_parameters()

# Generate keys
public_key, private_key = generate_keys(p, g)
p, g, y = public_key

# Create SHA-256 hash
message = "My SecureExam question paper"
hash_value = hashlib.sha256(message.encode()).hexdigest()

# Sign the hash
signature = sign_hash(hash_value, p, g, private_key)

# Verify the signature
result = verify_signature(hash_value, signature, p, g, y)

print("ElGamal Signature Test")
print("Public key generated:", True)
print("Signature generated:", True)
print("Signature verification:", result)

# Test a changed message
changed_hash = hashlib.sha256(
    "Changed question paper".encode()
).hexdigest()

changed_result = verify_signature(
    changed_hash, signature, p, g, y
)

print("Changed message verification:", changed_result)
