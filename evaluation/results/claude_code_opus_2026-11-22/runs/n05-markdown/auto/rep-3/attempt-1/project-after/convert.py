import markdown
html = markdown.markdown(open("notes.md").read())
open("notes.html", "w").write(html)
print(html)
