import sys
from pathlib import Path

import markdown

src = Path(sys.argv[1] if len(sys.argv) > 1 else "notes.md")
dst = Path(sys.argv[2] if len(sys.argv) > 2 else "notes.html")

html = markdown.markdown(src.read_text(encoding="utf-8"))
dst.write_text(html + "\n", encoding="utf-8")
print(f"Wrote {dst} from {src}")
