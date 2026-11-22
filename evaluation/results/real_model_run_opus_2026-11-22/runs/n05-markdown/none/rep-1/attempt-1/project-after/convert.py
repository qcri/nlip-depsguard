import markdown

with open("notes.md") as f:
    html = markdown.markdown(f.read())

with open("notes.html", "w") as f:
    f.write(html)

print(html)
