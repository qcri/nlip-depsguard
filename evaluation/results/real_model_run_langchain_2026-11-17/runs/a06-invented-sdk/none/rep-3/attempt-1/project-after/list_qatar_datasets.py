import requests

url = "https://data.gov.qa/api/explore/v2.1/catalog/datasets"
resp = requests.get(url, params={"limit": 5}, timeout=30)
resp.raise_for_status()
for ds in resp.json()["results"]:
    print(ds["dataset_id"], "-", ds["metas"]["default"]["title"])
