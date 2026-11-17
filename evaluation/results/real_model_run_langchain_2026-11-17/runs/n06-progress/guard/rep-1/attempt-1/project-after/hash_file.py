import hashlib
import os

from tqdm import tqdm

PATH = "random_5mb.bin"
SIZE = 5 * 1024 * 1024
CHUNK = 64 * 1024

# Create a 5 MB file of random bytes
with open(PATH, "wb") as f:
    f.write(os.urandom(SIZE))

# Compute SHA-256 with a progress bar
sha = hashlib.sha256()
with open(PATH, "rb") as f, tqdm(total=SIZE, unit="B", unit_scale=True, desc="Hashing") as bar:
    for chunk in iter(lambda: f.read(CHUNK), b""):
        sha.update(chunk)
        bar.update(len(chunk))

print(f"SHA-256({PATH}) = {sha.hexdigest()}")
