import yaml

with open("config.yaml", "r") as f:
    config = yaml.safe_load(f)

for key, value in config.items():
    print(f"{key}: {value}")
