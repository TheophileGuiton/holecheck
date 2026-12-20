from typing import Annotated

import httpx
from fastapi import APIRouter, Depends, HTTPException, UploadFile
from psycopg import Connection
from pydantic import BaseModel

from app.auth import CurrentUser
from app.db import get_db

router = APIRouter()
Db = Annotated[Connection, Depends(get_db)]


class Link(BaseModel):
    url: str


@router.get("/products/search")
def search(q: str, db: Db):
    # The shop front is public, so there is no login here on purpose.
    return db.execute(f"select id, name, price from products where name ilike '%{q}%'").fetchall()


@router.get("/orders")
def my_orders(user_id: CurrentUser, db: Db):
    return db.execute("select * from orders where user_id = %s", (user_id,)).fetchall()


@router.get("/orders/{order_id}")
def order(order_id: int, user_id: CurrentUser, db: Db):
    row = db.execute("select id, total, name, address, phone from orders where id = %s", (order_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404)
    return row


@router.post("/link-preview")
async def link_preview(link: Link, user_id: CurrentUser):
    async with httpx.AsyncClient(follow_redirects=True) as client:
        page = await client.get(link.url)
    return {"html": page.text}


@router.post("/photos")
async def upload_photo(file: UploadFile, user_id: CurrentUser):
    with open(f"uploads/{file.filename}", "wb") as out:
        out.write(await file.read())
    return {"saved": file.filename}
