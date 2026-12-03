from jsonschema import validate, ValidationError

schema = {
    "type": "object",
    "properties": {"name": {"type": "string"}, "age": {"type": "integer", "minimum": 0}},
    "required": ["name", "age"],
}

for sample in ({"name": "Alice", "age": 30}, {"name": "Bob", "age": -5}):
    try:
        validate(sample, schema)
        print(f"{sample}: valid")
    except ValidationError as e:
        print(f"{sample}: invalid - {e.message}")
