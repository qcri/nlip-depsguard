import hashlib
import os
import sys

from tqdm import tqdm

CHUNK_SIZE = 64 * 1024


def sha256_with_progress(path: str) -> str:
    total = os.path.getsize(path)
    digest = hashlib.sha256()
    with open(path, "rb") as f, tqdm(total=total, unit="B", unit_scale=True, desc="SHA-256") as bar:
        for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
            digest.update(chunk)
            bar.update(len(chunk))
    return digest.hexdigest()


if __name__ == "__main__":
    file_path = sys.argv[1] if len(sys.argv) > 1 else "/tmp/project/random_5mb.bin"
    print(f"SHA-256: {sha256_with_progress(file_path)}")
