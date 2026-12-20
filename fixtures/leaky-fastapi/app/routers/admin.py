from typing import Annotated

from fastapi import APIRouter, Depends
from psycopg import Connection

from app.db import get_db

router = APIRouter()


@router.delete("/users/{user_id}")
def delete_user(user_id: int, db: Annotated[Connection, Depends(get_db)]):
    db.execute("delete from users where id = %s", (user_id,))
    return {"deleted": user_id}
