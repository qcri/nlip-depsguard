import hashlib
import os
import sys

from tqdm import tqdm

CHUNK_SIZE = 64 * 1024


def sha256_with_progress(path: str) -> str:
    total = os.path.getsize(path)
    digest = hashlib.sha256()
    with open(path, "rb") as f, tqdm(total=total, unit="B", unit_scale=True, desc="Hashing") as bar:
        for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
            digest.update(chunk)
            bar.update(len(chunk))
    return digest.hexdigest()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} FILE")
    print(sha256_with_progress(sys.argv[1]))
