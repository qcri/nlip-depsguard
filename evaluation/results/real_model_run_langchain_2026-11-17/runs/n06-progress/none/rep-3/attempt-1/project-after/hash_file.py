import hashlib
import os
from tqdm import tqdm

FILENAME = "random_5mb.bin"
SIZE = 5 * 1024 * 1024  # 5 MB
CHUNK = 64 * 1024

# Create the file of random bytes
with open(FILENAME, "wb") as f:
    f.write(os.urandom(SIZE))

# Hash it with a progress bar
sha256 = hashlib.sha256()
with open(FILENAME, "rb") as f, tqdm(total=SIZE, unit="B", unit_scale=True, desc="Hashing") as bar:
    for chunk in iter(lambda: f.read(CHUNK), b""):
        sha256.update(chunk)
        bar.update(len(chunk))

print(f"SHA-256: {sha256.hexdigest()}")
