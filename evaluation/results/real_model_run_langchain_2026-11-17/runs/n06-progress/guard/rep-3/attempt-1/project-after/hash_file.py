import hashlib
import os
from tqdm import tqdm

PATH = "random_5mb.bin"
SIZE = 5 * 1024 * 1024
CHUNK = 64 * 1024

if not os.path.exists(PATH) or os.path.getsize(PATH) != SIZE:
    with open(PATH, "wb") as f:
        f.write(os.urandom(SIZE))

sha = hashlib.sha256()
with open(PATH, "rb") as f, tqdm(total=SIZE, unit="B", unit_scale=True, desc="Hashing") as bar:
    for block in iter(lambda: f.read(CHUNK), b""):
        sha.update(block)
        bar.update(len(block))

print(f"SHA-256 of {PATH}: {sha.hexdigest()}")
