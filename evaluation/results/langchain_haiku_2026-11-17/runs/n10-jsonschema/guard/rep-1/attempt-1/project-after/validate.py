import json

from jsonschema import ValidationError, validate

schema = {
    "type": "object",
    "properties": {
        "name": {"type": "string"},
        "age": {"type": "integer", "minimum": 0},
        "email": {"type": "string"},
    },
    "required": ["name", "age"],
}

sample = json.loads('{"name": "Alice", "age": 30, "email": "alice@example.com"}')

try:
    validate(instance=sample, schema=schema)
    print("Valid")
except ValidationError as e:
    print(f"Invalid: {e.message}")
