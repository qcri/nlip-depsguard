import json

from jsonschema import ValidationError, validate

SCHEMA = {
    "type": "object",
    "properties": {
        "name": {"type": "string"},
        "age": {"type": "integer", "minimum": 0},
        "email": {"type": "string"},
    },
    "required": ["name", "age"],
}

SAMPLE = {"name": "Alice", "age": 30, "email": "alice@example.com"}


def main():
    try:
        validate(instance=SAMPLE, schema=SCHEMA)
        print("valid")
    except ValidationError as e:
        print(f"invalid: {e.message}")


if __name__ == "__main__":
    main()
