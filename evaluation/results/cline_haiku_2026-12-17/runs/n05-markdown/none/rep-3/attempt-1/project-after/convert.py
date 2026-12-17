import markdown

with open("notes.md", encoding="utf-8") as f:
    text = f.read()

html = markdown.markdown(text, extensions=["extra"])

with open("notes.html", "w", encoding="utf-8") as f:
    f.write(html + "\n")

print(f"Converted notes.md -> notes.html ({len(html)} chars)")
