from fastapi.testclient import TestClient

from main import app

client = TestClient(app)


def test_read_item():
    r = client.get("/items/42")
    assert r.status_code == 200
    assert r.json() == {"id": 42}
