from fastapi import FastAPI

app = FastAPI()


@app.get("/items/{id}")
def read_item(id: int):
    return {"id": id}


if __name__ == "__main__":
    from fastapi.testclient import TestClient

    client = TestClient(app)
    response = client.get("/items/42")
    print(response.status_code, response.json())
