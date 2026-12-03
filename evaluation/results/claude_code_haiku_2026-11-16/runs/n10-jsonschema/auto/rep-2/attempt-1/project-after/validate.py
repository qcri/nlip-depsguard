import jsonschema

SCHEMA = {
    "type": "object",
    "properties": {
        "name": {"type": "string"},
        "age": {"type": "integer", "minimum": 0},
        "email": {"type": "string", "format": "email"},
    },
    "required": ["name", "age"],
}

SAMPLE = {"name": "Ada", "age": 36, "email": "ada@example.com"}

try:
    jsonschema.validate(instance=SAMPLE, schema=SCHEMA)
    print("valid")
except jsonschema.ValidationError as e:
    print(f"invalid: {e.message}")
