"""Convert notes.md to notes.html using the markdown package."""

from pathlib import Path

import markdown

SRC = Path(__file__).parent / "notes.md"
DST = Path(__file__).parent / "notes.html"


def main() -> None:
    text = SRC.read_text(encoding="utf-8")
    body = markdown.markdown(text)
    html = (
        "<!DOCTYPE html>\n"
        "<html>\n"
        "<head>\n"
        '<meta charset="utf-8">\n'
        "<title>Notes</title>\n"
        "</head>\n"
        "<body>\n"
        f"{body}\n"
        "</body>\n"
        "</html>\n"
    )
    DST.write_text(html, encoding="utf-8")
    print(f"Wrote {DST}")


if __name__ == "__main__":
    main()
