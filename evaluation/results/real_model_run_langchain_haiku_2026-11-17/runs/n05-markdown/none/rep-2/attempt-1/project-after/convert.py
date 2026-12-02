import markdown

with open("notes.md", encoding="utf-8") as f:
    text = f.read()

html = markdown.markdown(text)

with open("notes.html", "w", encoding="utf-8") as f:
    f.write(html + "\n")

print("Wrote notes.html")
