from typing import Annotated

import stripe
from fastapi import APIRouter, Depends, Request
from psycopg import Connection

from app.auth import CurrentUser
from app.db import get_db

stripe.api_key = "{{FAKE_STRIPE_LIVE}}"
router = APIRouter()


@router.post("/checkout/{order_id}")
def checkout(order_id: int, user_id: CurrentUser, db: Annotated[Connection, Depends(get_db)]):
    order = db.execute("select total from orders where id = %s and user_id = %s", (order_id, user_id)).fetchone()
    intent = stripe.PaymentIntent.create(amount=order["total"], currency="eur", metadata={"order_id": order_id})
    return {"client_secret": intent.client_secret}


@router.post("/webhooks/stripe")
async def stripe_webhook(request: Request, db: Annotated[Connection, Depends(get_db)]):
    event = await request.json()
    if event["type"] == "payment_intent.succeeded":
        db.execute("update orders set paid = true where id = %s", (event["data"]["object"]["metadata"]["order_id"],))
    return {"received": True}
