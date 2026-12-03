from django.urls import path

from .views import (
    LoginView,
    LogoutView,
    MeView,
    PasswordChangeView,
    RefreshView,
    RegisterView,
    VerifyEmailView,
)


urlpatterns = [
    path("register/", RegisterView.as_view(), name = "register"),
    path("verify-email/", VerifyEmailView.as_view(), name = "verify-email"),
    path("login/", LoginView.as_view(), name = "login"),
    path("refresh/", RefreshView.as_view(), name = "refresh"),
    path("logout/", LogoutView.as_view(), name = "logout"),
    path("me/", MeView.as_view(), name = "me"),
    path("password/change/", PasswordChangeView.as_view(), name = "password-change",),
]
