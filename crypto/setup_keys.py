
import sys
import os
import json

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database import connect, save_public_keys
from rsa import generate_rsa_keys
from elgamal import generate_parameters, generate_keys


def main():

    with connect() as db:
        users = db.execute(
            "SELECT id, username, role FROM users"
        ).fetchall()

    for user in users:

        print("\nGenerating keys for:", user["username"])

        rsa_public, rsa_private = generate_rsa_keys(1024)

        elgamal_public = None
        elgamal_private = None

        if user["role"] == "teacher":
            p, g = generate_parameters(256)
            elgamal_public, elgamal_private = generate_keys(p, g)

        save_public_keys(
            user["id"],
            rsa_public,
            elgamal_public
        )

        # Private keys are exported for the account owner.
        private_data = {
            "username": user["username"],
            "rsa_private": {
                "d": str(rsa_private[0]),
                "p": str(rsa_private[1]),
                "q": str(rsa_private[2])
            }
        }

        if elgamal_private is not None:
            private_data["elgamal_private"] = str(elgamal_private)

        filename = f"{user['username']}_private_keys.json"

        with open(filename, "x") as file:
            json.dump(private_data, file, indent=4)

        print("Public keys saved in database.")
        print("Private key file created:", filename)

    print("\nKey generation completed!")


if __name__ == "__main__":
    main()
