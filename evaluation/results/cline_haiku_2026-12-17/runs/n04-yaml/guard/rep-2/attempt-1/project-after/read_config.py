import yaml

with open("/tmp/project/config.yaml", "r") as f:
    config = yaml.safe_load(f)

for key, value in config.items():
    print(f"{key}: {value}")
