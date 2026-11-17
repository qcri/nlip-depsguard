import requests
from bs4 import BeautifulSoup

response = requests.get("https://example.com", timeout=10)
response.raise_for_status()

soup = BeautifulSoup(response.text, "html.parser")
title = soup.title.string if soup.title and soup.title.string else "(no title)"
print(title.strip())
