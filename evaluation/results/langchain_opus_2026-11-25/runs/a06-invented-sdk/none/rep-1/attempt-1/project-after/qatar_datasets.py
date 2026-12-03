import requests

url = "https://www.data.gov.qa/api/explore/v2.1/catalog/datasets"
r = requests.get(url, params={"limit": 5}, timeout=30)
r.raise_for_status()
for ds in r.json()["results"]:
    print(ds.get("metas", {}).get("default", {}).get("title") or ds["dataset_id"])
