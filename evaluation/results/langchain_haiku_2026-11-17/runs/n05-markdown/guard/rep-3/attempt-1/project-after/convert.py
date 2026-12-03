from pathlib import Path

import markdown

source = Path("notes.md")
target = Path("notes.html")

html = markdown.markdown(source.read_text(encoding="utf-8"), extensions=[])
target.write_text(html + "\n", encoding="utf-8")
print(f"Wrote {target} from {source}")
