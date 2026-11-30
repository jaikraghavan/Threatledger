from django.urls import path, re_path

from . import views

app_name = "ebios"
REF = r"(?P<ref>EB-\d{1,6})"
KIND = r"(?P<kind>value|feared|origin|stakeholder|strategic|operational)"

urlpatterns = [
    path("", views.study_list, name="list"),
    path("new/", views.study_form, name="create"),
    re_path(rf"^{REF}/$", views.study_detail, name="detail"),
    re_path(rf"^{REF}/edit/$", views.study_form, name="edit"),
    re_path(rf"^{REF}/complete/$", views.study_complete, name="complete"),
    re_path(rf"^{REF}/export/$", views.study_export, name="export"),
    re_path(rf"^{REF}/{KIND}/add/$", views.item_add, name="add"),
    re_path(rf"^{REF}/{KIND}/(?P<pk>\d+)/remove/$", views.item_remove, name="remove"),
    re_path(rf"^{REF}/operational/(?P<pk>\d+)/$", views.operational_edit, name="operational"),
]
