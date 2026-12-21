import hashlib

salt = bytes.fromhex("a3f1c9e04b7721d58e6c0ab4d19f3e27")
rounds = 260000
pw = "ChangeMe123!"
dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, rounds)
print("pbkdf2_sha256$%s$%s$%s" % (rounds, salt.hex(), dk.hex()))
