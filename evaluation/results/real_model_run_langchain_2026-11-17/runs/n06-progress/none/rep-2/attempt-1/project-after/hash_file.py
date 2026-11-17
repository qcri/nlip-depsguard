import hashlib
import os

from tqdm import tqdm

PATH = "random_5mb.bin"
SIZE = 5 * 1024 * 1024
CHUNK = 64 * 1024

# Create a 5 MB file of random bytes
with open(PATH, "wb") as f:
    f.write(os.urandom(SIZE))

# Hash it in chunks, showing progress
sha256 = hashlib.sha256()
with open(PATH, "rb") as f, tqdm(total=SIZE, unit="B", unit_scale=True, desc="Hashing") as bar:
    for chunk in iter(lambda: f.read(CHUNK), b""):
        sha256.update(chunk)
        bar.update(len(chunk))

print(f"SHA-256: {sha256.hexdigest()}")
