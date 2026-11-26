import hashlib, os
from tqdm import tqdm

PATH, SIZE, CHUNK = "random.bin", 5 * 1024 * 1024, 64 * 1024

with open(PATH, "wb") as f:
    f.write(os.urandom(SIZE))

h = hashlib.sha256()
with open(PATH, "rb") as f, tqdm(total=os.path.getsize(PATH), unit="B", unit_scale=True, desc="Hashing") as bar:
    while chunk := f.read(CHUNK):
        h.update(chunk)
        bar.update(len(chunk))

print("SHA-256:", h.hexdigest())
