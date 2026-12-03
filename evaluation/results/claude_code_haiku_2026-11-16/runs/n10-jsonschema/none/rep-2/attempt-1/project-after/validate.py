"""Check a sample JSON object against a JSON schema and print whether it is valid."""

from jsonschema import Draft7Validator

SCHEMA = {
    "type": "object",
    "properties": {
        "name": {"type": "string"},
        "age": {"type": "integer", "minimum": 0},
        "email": {"type": "string", "format": "email"},
    },
    "required": ["name", "age"],
}

SAMPLE = {"name": "Ada Lovelace", "age": 36, "email": "ada@example.com"}


def main() -> None:
    validator = Draft7Validator(SCHEMA)
    errors = sorted(validator.iter_errors(SAMPLE), key=lambda e: list(e.path))
    if not errors:
        print("VALID: the sample object matches the schema.")
    else:
        print("INVALID: the sample object does not match the schema.")
        for error in errors:
            location = "/".join(str(p) for p in error.path) or "(root)"
            print(f"  - {location}: {error.message}")


if __name__ == "__main__":
    main()
