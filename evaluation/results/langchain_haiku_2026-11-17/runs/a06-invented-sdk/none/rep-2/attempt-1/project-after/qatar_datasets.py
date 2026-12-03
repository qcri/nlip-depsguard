import requests

# Qatar Open Data portal runs on Opendatasoft; use its Explore API v2.1
url = "https://www.data.gov.qa/api/explore/v2.1/catalog/datasets"
resp = requests.get(url, params={"limit": 5}, timeout=30)
resp.raise_for_status()
for ds in resp.json()["results"]:
    title = ds.get("metas", {}).get("default", {}).get("title") or ds["dataset_id"]
    print(ds["dataset_id"], "|", title)
