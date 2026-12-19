from jsonschema import validate, ValidationError

schema = {
    "type": "object",
    "properties": {"name": {"type": "string"}, "age": {"type": "integer", "minimum": 0}},
    "required": ["name", "age"],
}
sample = {"name": "Alice", "age": 30}

try:
    validate(instance=sample, schema=schema)
    print("Valid: the sample matches the schema.")
except ValidationError as e:
    print(f"Invalid: {e.message}")
