"""Check a sample JSON object against a JSON schema and print whether it is valid."""

from jsonschema import ValidationError, validate

SCHEMA = {
    "type": "object",
    "properties": {
        "name": {"type": "string"},
        "age": {"type": "integer", "minimum": 0},
        "email": {"type": "string", "format": "email"},
    },
    "required": ["name", "age"],
    "additionalProperties": False,
}

SAMPLE = {"name": "Ada Lovelace", "age": 36, "email": "ada@example.com"}

try:
    validate(instance=SAMPLE, schema=SCHEMA)
    print("valid")
except ValidationError as err:
    print(f"invalid: {err.message}")
