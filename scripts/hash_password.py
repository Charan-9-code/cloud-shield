"""Create an ADMIN_PASSWORD_HASH value for .env.

    python scripts/hash_password.py
"""

import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.utils.security import hash_password


def main():
    password = getpass.getpass("New admin password: ")
    confirm = getpass.getpass("Confirm password: ")
    if password != confirm:
        sys.exit("The passwords do not match.")
    print(hash_password(password))
    print("Copy the hash into ADMIN_PASSWORD_HASH. Do not store the password.")


if __name__ == "__main__":
    main()
