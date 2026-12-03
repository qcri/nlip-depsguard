import requests
from bs4 import BeautifulSoup

resp = requests.get("https://example.com", timeout=10)
resp.raise_for_status()
print(BeautifulSoup(resp.text, "html.parser").title.string)
