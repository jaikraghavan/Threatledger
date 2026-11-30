from django.urls import path

from . import people, views

app_name = "org"

urlpatterns = [
    path("units/", views.unit_list, name="units"),
    path("units/new/", views.unit_form, name="unit_create"),
    path("units/<int:pk>/edit/", views.unit_form, name="unit_edit"),
    path("units/<int:pk>/delete/", views.unit_delete, name="unit_delete"),
    path("workflow/", views.workflow, name="workflow"),
    path("fields/", views.custom_fields, name="custom_fields"),
    path("fields/new/", views.custom_field_form, name="custom_field_create"),
    path("fields/<int:pk>/", views.custom_field_form, name="custom_field_edit"),
    path("users/", people.users, name="users"),
    path("users/<int:pk>/", people.user_edit, name="user_edit"),
    path("roles/", people.roles, name="roles"),
    path("roles/new/", people.role_form, name="role_create"),
    path("roles/<int:pk>/", people.role_form, name="role_edit"),
    path("sso/", people.sso, name="sso"),
    path("sso/new/", people.provider_form, name="provider_create"),
    path("sso/<int:pk>/", people.provider_form, name="provider_edit"),
    path("scim/issue/", people.scim_issue, name="scim_issue"),
    path("scim/<int:pk>/revoke/", people.scim_revoke, name="scim_revoke"),
]
