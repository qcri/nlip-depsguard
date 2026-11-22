import hashlib, os
from tqdm import tqdm

path, size, chunk = "random.bin", 5 * 1024 * 1024, 64 * 1024
with open(path, "wb") as f:
    f.write(os.urandom(size))

h = hashlib.sha256()
with open(path, "rb") as f, tqdm(total=size, unit="B", unit_scale=True, desc="Hashing") as bar:
    while data := f.read(chunk):
        h.update(data)
        bar.update(len(data))
print(f"SHA-256: {h.hexdigest()}")
