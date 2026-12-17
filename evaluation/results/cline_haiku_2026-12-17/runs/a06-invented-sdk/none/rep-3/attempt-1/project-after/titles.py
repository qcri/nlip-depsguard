import json, urllib.request
url = 'https://www.data.gov.qa/api/explore/v2.1/catalog/datasets?limit=5'
with urllib.request.urlopen(url, timeout=30) as r:
    data = json.load(r)
for ds in data['results']:
    print(ds['dataset_id'] + ': ' + ds['metas']['default']['title'])
