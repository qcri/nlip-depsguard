import requests  # needs: pip install requests

print(requests.get('https://example.com').status_code)
