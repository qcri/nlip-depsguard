import requests

URL = "https://www.data.gov.qa/api/explore/v2.1/catalog/datasets"
r = requests.get(URL, params={"limit": 5}, timeout=30)
r.raise_for_status()
for ds in r.json()["results"]:
    print(ds["metas"]["default"]["title"])
