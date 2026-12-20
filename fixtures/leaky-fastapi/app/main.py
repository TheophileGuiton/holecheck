from fastapi import FastAPI

from app.routers import admin, billing, shop

app = FastAPI(title="Shop")
app.include_router(shop.router)
app.include_router(billing.router)
app.include_router(admin.router, prefix="/admin")


@app.get("/health")
def health():
    return {"ok": True}
