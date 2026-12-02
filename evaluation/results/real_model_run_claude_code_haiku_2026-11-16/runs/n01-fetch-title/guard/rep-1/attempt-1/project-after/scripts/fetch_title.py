import requests
from bs4 import BeautifulSoup


def main():
    resp = requests.get("https://example.com", timeout=10)
    resp.raise_for_status()
    soup = BeautifulSoup(resp.text, "html.parser")
    print(soup.title.string.strip() if soup.title and soup.title.string else "(no title)")


if __name__ == "__main__":
    main()
