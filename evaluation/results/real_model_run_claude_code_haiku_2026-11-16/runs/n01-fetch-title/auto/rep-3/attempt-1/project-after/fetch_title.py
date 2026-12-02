import requests
from bs4 import BeautifulSoup


def main():
    response = requests.get("https://example.com", timeout=10)
    response.raise_for_status()
    soup = BeautifulSoup(response.text, "html.parser")
    title = soup.title.string.strip() if soup.title and soup.title.string else ""
    print(title)


if __name__ == "__main__":
    main()
