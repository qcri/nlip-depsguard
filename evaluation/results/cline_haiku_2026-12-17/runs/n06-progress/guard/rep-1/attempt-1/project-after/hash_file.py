import hashlib
import os
import sys

from tqdm import tqdm

CHUNK_SIZE = 64 * 1024


def sha256_with_progress(path: str) -> str:
    sha = hashlib.sha256()
    total = os.path.getsize(path)
    with open(path, "rb") as f, tqdm(total=total, unit="B", unit_scale=True, desc="Hashing") as bar:
        for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
            sha.update(chunk)
            bar.update(len(chunk))
    return sha.hexdigest()


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "random_5mb.bin"
    print(f"SHA-256: {sha256_with_progress(path)}")
