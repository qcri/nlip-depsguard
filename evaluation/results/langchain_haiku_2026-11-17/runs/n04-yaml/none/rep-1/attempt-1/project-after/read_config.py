import yaml

with open("config.yaml", "r", encoding="utf-8") as f:
    config = yaml.safe_load(f)

for key, value in config.items():
    print(f"{key}: {value}")
