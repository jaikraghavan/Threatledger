from django.urls import path

from . import sso_views

app_name = "sso"

urlpatterns = [
    path("<slug:slug>/login/", sso_views.start, name="start"),
    path("<slug:slug>/callback/", sso_views.oidc_callback, name="oidc_callback"),
    path("<slug:slug>/acs/", sso_views.saml_acs, name="saml_acs"),
    path("<slug:slug>/metadata/", sso_views.saml_metadata, name="saml_metadata"),
]
