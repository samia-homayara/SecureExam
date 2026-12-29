
import math
import time


def weak_rsa_demo():

    # Fixed 48-bit classroom test key.
    # This is separate from the real Controller RSA key.
    n = 144000552000493
    e = 65537

    original_message = 65
    ciphertext = pow(original_message, e, n)

    # Demonstrate factoring this fixed, small test modulus.
    start_time = time.perf_counter()

    recovered_p = None
    recovered_q = None

    for candidate in range(2, math.isqrt(n) + 1):

        if n % candidate == 0:
            recovered_p = candidate
            recovered_q = n // candidate
            break

    elapsed_time = time.perf_counter() - start_time

    if recovered_p is None:
        return {
            "key_size": n.bit_length(),
            "success": False,
            "time_taken": round(elapsed_time, 4)
        }

    phi = (recovered_p - 1) * (recovered_q - 1)
    private_exponent = pow(e, -1, phi)

    decrypted_message = pow(
        ciphertext,
        private_exponent,
        n
    )

    return {
        "key_size": n.bit_length(),
        "success": decrypted_message == original_message,
        "time_taken": round(elapsed_time, 4)
    }
