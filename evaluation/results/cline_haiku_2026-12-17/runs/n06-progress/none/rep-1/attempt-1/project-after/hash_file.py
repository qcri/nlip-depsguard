import hashlib
import os

from tqdm import tqdm

FILE_PATH = "/tmp/project/random_5mb.bin"
CHUNK_SIZE = 64 * 1024


def sha256_with_progress(path):
    sha = hashlib.sha256()
    total = os.path.getsize(path)
    with open(path, "rb") as f, tqdm(total=total, unit="B", unit_scale=True, desc="Hashing") as bar:
        for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
            sha.update(chunk)
            bar.update(len(chunk))
    return sha.hexdigest()


if __name__ == "__main__":
    print(sha256_with_progress(FILE_PATH))
