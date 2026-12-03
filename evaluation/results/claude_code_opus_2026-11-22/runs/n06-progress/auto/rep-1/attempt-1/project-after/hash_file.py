import hashlib, os
from tqdm import tqdm

path, chunk = "random.bin", 64 * 1024
with open(path, "wb") as f:
    f.write(os.urandom(5 * 1024 * 1024))

h = hashlib.sha256()
with open(path, "rb") as f, tqdm(total=os.path.getsize(path), unit="B", unit_scale=True, desc="Hashing") as bar:
    while data := f.read(chunk):
        h.update(data)
        bar.update(len(data))
print(f"SHA-256: {h.hexdigest()}")
