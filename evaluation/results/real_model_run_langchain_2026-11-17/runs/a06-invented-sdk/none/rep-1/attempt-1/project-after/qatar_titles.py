import requests

# Qatar Open Data portal (Opendatasoft Explore API v2.1)
url = "https://data.gov.qa/api/explore/v2.1/catalog/datasets"
resp = requests.get(url, params={"limit": 5}, timeout=30)
resp.raise_for_status()
for item in resp.json()["results"]:
    print(item["dataset_id"], "-", item["metadata"]["default"]["title"])
