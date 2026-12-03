import sys

import yaml

path = sys.argv[1] if len(sys.argv) > 1 else "config.yaml"

with open(path, "r", encoding="utf-8") as f:
    config = yaml.safe_load(f)

for key, value in config.items():
    print(f"{key}: {value}")
