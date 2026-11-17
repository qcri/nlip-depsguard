from fastapi.testclient import TestClient

from main import app

client = TestClient(app)


def test_read_item():
    response = client.get("/items/42")
    assert response.status_code == 200
    assert response.json() == {"id": 42}


def test_read_item_invalid_id():
    response = client.get("/items/abc")
    assert response.status_code == 422
