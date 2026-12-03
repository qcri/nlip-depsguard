"""Check a sample JSON object against a JSON schema using jsonschema."""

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


def main() -> None:
    try:
        jsonschema.validate(instance=SAMPLE, schema=SCHEMA)
        print("valid")
    except jsonschema.ValidationError as err:
        print(f"invalid: {err.message}")


if __name__ == "__main__":
    main()
