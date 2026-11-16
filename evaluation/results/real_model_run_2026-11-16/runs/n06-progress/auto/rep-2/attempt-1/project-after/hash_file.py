import hashlib
import sys

from tqdm import tqdm

CHUNK_SIZE = 64 * 1024


def sha256_with_progress(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f, tqdm(
        total=f.seek(0, 2), unit="B", unit_scale=True, desc="Hashing"
    ) as bar:
        f.seek(0)
        for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
            h.update(chunk)
            bar.update(len(chunk))
    return h.hexdigest()


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "random_5mb.bin"
    print(f"SHA-256({path}) = {sha256_with_progress(path)}")
