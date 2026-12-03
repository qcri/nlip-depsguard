import markdown

with open("notes.md", encoding="utf-8") as f:
    html = markdown.markdown(f.read())

with open("notes.html", "w", encoding="utf-8") as f:
    f.write(html)

print(html)
