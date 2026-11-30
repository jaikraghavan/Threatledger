from django.urls import path, re_path

from . import views

app_name = "quant"
REF = r"(?P<ref>QS-\d{1,6})"

urlpatterns = [
    path("", views.scenario_list, name="list"),
    path("new/", views.scenario_form, name="create"),
    re_path(rf"^{REF}/$", views.scenario_detail, name="detail"),
    re_path(rf"^{REF}/edit/$", views.scenario_form, name="edit"),
    re_path(rf"^{REF}/treatments/$", views.treatment_add, name="treatment_add"),
    re_path(
        rf"^{REF}/treatments/(?P<pk>\d+)/remove/$", views.treatment_remove, name="treatment_remove"
    ),
]
