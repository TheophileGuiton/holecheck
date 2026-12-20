import hashlib
import hmac
import json
import os

from django.contrib.auth.decorators import login_required
from django.db import connection
from django.http import HttpResponse, HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from shop.models import Order

SORTS = {"name": "name", "price": "price_cents"}


@require_GET
def products(request):
    """The public shop front."""
    order = SORTS.get(request.GET.get("sort"), "name")
    with connection.cursor() as cursor:
        cursor.execute(f"select name, price_cents from shop_product where name ilike %s order by {order}", [f"%{request.GET.get('q', '')}%"])
        rows = cursor.fetchall()
    return render(request, "products.html", {"rows": rows})


@login_required
def orders(request):
    return render(request, "orders.html", {"orders": Order.objects.filter(owner=request.user)})


@login_required
def order(request, order_id):
    return render(request, "orders.html", {"orders": [get_object_or_404(Order, id=order_id, owner=request.user)]})


@login_required
@require_POST
def cancel(request, order_id):
    Order.objects.filter(id=order_id, owner=request.user, paid=False).update(cancelled=True)
    return redirect("/orders/")


@csrf_exempt
@require_POST
def payment_webhook(request):
    expected = hmac.new(os.environ["PAYMENT_WEBHOOK_SECRET"].encode(), request.body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, request.headers.get("X-Signature", "")):
        return HttpResponseForbidden()
    event = json.loads(request.body)
    if event["type"] == "paid":
        Order.objects.filter(id=event["order_id"]).update(paid=True)
    return HttpResponse(status=204)
