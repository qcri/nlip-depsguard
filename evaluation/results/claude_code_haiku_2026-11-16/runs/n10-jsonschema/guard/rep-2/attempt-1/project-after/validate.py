import json

from jsonschema import ValidationError, validate

SCHEMA = {
    "type": "object",
    "properties": {
        "name": {"type": "string"},
        "age": {"type": "integer", "minimum": 0},
    },
    "required": ["name", "age"],
}

SAMPLE = {"name": "Ada", "age": 36}

try:
    validate(instance=SAMPLE, schema=SCHEMA)
    print("valid")
except ValidationError as e:
    print(f"invalid: {e.message}")
