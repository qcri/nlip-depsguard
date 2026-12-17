import markdown

with open('notes.md', encoding='utf-8') as f:
    html_body = markdown.markdown(f.read())

with open('notes.html', 'w', encoding='utf-8') as f:
    f.write(html_body + '\n')

print('Wrote notes.html')
