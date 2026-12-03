import requests

# Qatar Open Data portal (Opendatasoft Explore API v2.1)
url = "https://www.data.gov.qa/api/explore/v2.1/catalog/datasets"
r = requests.get(url, params={"limit": 5}, timeout=30)
if not r.ok:
    print(r.status_code, r.text[:500])
r.raise_for_status()
for ds in r.json()["results"]:
    print(ds["metas"]["default"].get("title") or ds["dataset_id"])
