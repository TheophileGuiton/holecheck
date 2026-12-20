from django.contrib.auth.views import LoginView, LogoutView
from django.urls import path

from shop import views

urlpatterns = [
    path("", views.products),
    path("orders/", views.orders),
    path("orders/<int:order_id>/", views.order),
    path("orders/<int:order_id>/cancel/", views.cancel),
    path("webhooks/payment/", views.payment_webhook),
    path("login/", LoginView.as_view(template_name="login.html")),
    path("logout/", LogoutView.as_view(next_page="/")),
]
