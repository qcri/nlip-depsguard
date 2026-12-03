from fastapi import FastAPI

app = FastAPI()


@app.get("/items/{id}")
def read_item(id: str):
    return {"id": id}
