import json

from jsonschema import ValidationError, validate

schema = {
    "type": "object",
    "properties": {
        "name": {"type": "string"},
        "age": {"type": "integer", "minimum": 0},
    },
    "required": ["name", "age"],
}

sample = {"name": "Alice", "age": 30}

try:
    validate(instance=sample, schema=schema)
    print("Valid")
except ValidationError as e:
    print(f"Invalid: {e.message}")
