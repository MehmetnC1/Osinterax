from fastapi import FastAPI
from fastapi.responses import JSONResponse
import uvicorn

app = FastAPI(title="Osinterax MVP", version="0.1.0")

@app.get("/")
async def root():
    return {"message": "Osinterax MVP is running", "version": "0.1.0"}

@app.post("/analyze/{input_type}")
async def analyze(input_type: str):
    return JSONResponse(content={"input_type": input_type, "status": "pending", "message": "Analysis endpoint - not yet implemented"})

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)