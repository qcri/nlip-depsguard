import hashlib
import os
import sys

from tqdm import tqdm

CHUNK_SIZE = 64 * 1024


def sha256_with_progress(path: str) -> str:
    total = os.path.getsize(path)
    h = hashlib.sha256()
    with open(path, "rb") as f, tqdm(total=total, unit="B", unit_scale=True, desc="Hashing") as bar:
        for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
            h.update(chunk)
            bar.update(len(chunk))
    return h.hexdigest()


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "random_5mb.bin"
    if not os.path.exists(path):
        with open(path, "wb") as f:
            f.write(os.urandom(5 * 1024 * 1024))
    print(f"SHA-256: {sha256_with_progress(path)}")
