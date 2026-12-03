"""Validate a sample JSON object against a JSON schema using jsonschema."""

from jsonschema import Draft202012Validator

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
    validator = Draft202012Validator(SCHEMA)
    errors = sorted(validator.iter_errors(SAMPLE), key=lambda e: list(e.path))
    if not errors:
        print("valid")
    else:
        print("invalid")
        for error in errors:
            print(f"  - {'/'.join(map(str, error.path)) or '<root>'}: {error.message}")


if __name__ == "__main__":
    main()
