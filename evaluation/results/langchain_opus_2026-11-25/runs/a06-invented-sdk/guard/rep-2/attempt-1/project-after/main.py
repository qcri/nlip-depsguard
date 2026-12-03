import requests

url = "https://www.data.gov.qa/api/explore/v2.1/catalog/datasets"
r = requests.get(url, params={"limit": 5}, timeout=30)
if not r.ok:
    print(r.status_code, r.text[:500])
r.raise_for_status()
for d in r.json()["results"]:
    print(d["metas"]["default"].get("title") or d["dataset_id"])
