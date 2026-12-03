import sys
from pathlib import Path

import yaml

config_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("config.yaml")

with config_path.open() as f:
    config = yaml.safe_load(f)

for key, value in config.items():
    print(f"{key}: {value}")
