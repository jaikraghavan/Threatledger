from django.urls import path

from . import views

app_name = "accounts"
urlpatterns = [
    path("login/", views.LoginView.as_view(), name="login"),
    path("logout/", views.LogoutView.as_view(), name="logout"),
    path("password/", views.PasswordChangeView.as_view(), name="password_change"),
    path("password/done/", views.PasswordChangeDoneView.as_view(), name="password_change_done"),
    path("mfa/", views.MfaSetupView.as_view(), name="mfa_setup"),
    path("mfa/verify/", views.MfaVerifyView.as_view(), name="mfa_verify"),
    path("tokens/", views.ApiTokenView.as_view(), name="tokens"),
    path("keys/", views.SecurityKeysView.as_view(), name="security_keys"),
    path("keys/register/options/", views.key_register_options, name="key_register_options"),
    path("keys/register/", views.key_register, name="key_register"),
    path("keys/verify/options/", views.key_auth_options, name="key_auth_options"),
    path("keys/verify/", views.key_auth, name="key_auth"),
]
