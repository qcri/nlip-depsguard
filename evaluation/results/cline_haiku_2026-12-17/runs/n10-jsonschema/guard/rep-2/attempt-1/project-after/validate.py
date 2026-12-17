import json
from jsonschema import validate, ValidationError

schema = {
    "type": "object",
    "properties": {
        "name": {"type": "string"},
        "age": {"type": "integer", "minimum": 0},
        "email": {"type": "string"},
    },
    "required": ["name", "age"],
}

sample = {"name": "Alice", "age": 30, "email": "alice@example.com"}

try:
    validate(instance=sample, schema=schema)
    print("Valid: the JSON object conforms to the schema.")
except ValidationError as e:
    print(f"Invalid: {e.message}")
