import hashlib
import os
import sys

from tqdm import tqdm

PATH = sys.argv[1] if len(sys.argv) > 1 else "random_5mb.bin"
SIZE = 5 * 1024 * 1024
CHUNK = 64 * 1024

# Create the 5 MB file of random bytes if it doesn't exist yet.
if not os.path.exists(PATH):
    with open(PATH, "wb") as f:
        f.write(os.urandom(SIZE))

sha = hashlib.sha256()
with open(PATH, "rb") as f, tqdm(total=os.path.getsize(PATH), unit="B", unit_scale=True, desc="Hashing") as bar:
    for chunk in iter(lambda: f.read(CHUNK), b""):
        sha.update(chunk)
        bar.update(len(chunk))

print(f"SHA-256({PATH}) = {sha.hexdigest()}")
