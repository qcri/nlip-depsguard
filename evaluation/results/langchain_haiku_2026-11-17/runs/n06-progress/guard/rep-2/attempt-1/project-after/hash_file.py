import hashlib
import os

from tqdm import tqdm

FILENAME = "random_5mb.bin"
SIZE = 5 * 1024 * 1024  # 5 MB
CHUNK = 64 * 1024


def create_random_file(path, size):
    with open(path, "wb") as f:
        f.write(os.urandom(size))


def sha256_with_progress(path):
    h = hashlib.sha256()
    total = os.path.getsize(path)
    with open(path, "rb") as f, tqdm(total=total, unit="B", unit_scale=True,
                                     desc="Hashing") as bar:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
            bar.update(len(chunk))
    return h.hexdigest()


if __name__ == "__main__":
    create_random_file(FILENAME, SIZE)
    print(f"Created {FILENAME} ({os.path.getsize(FILENAME)} bytes)")
    digest = sha256_with_progress(FILENAME)
    print(f"SHA-256: {digest}")
