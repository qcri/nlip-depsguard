from pathlib import Path

import markdown

src = Path("notes.md")
dst = Path("notes.html")

html = markdown.markdown(src.read_text(encoding="utf-8"))
dst.write_text(html + "\n", encoding="utf-8")
print(f"Converted {src} -> {dst}")
