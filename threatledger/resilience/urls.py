from django.urls import path, re_path

from . import views

app_name = "resilience"
REF = r"(?P<ref>BP-\d{1,6})"

urlpatterns = [
    path("", views.process_list, name="list"),
    path("new/", views.process_form, name="create"),
    re_path(rf"^{REF}/$", views.process_detail, name="detail"),
    re_path(rf"^{REF}/edit/$", views.process_form, name="edit"),
    re_path(rf"^{REF}/impacts/$", views.process_impacts, name="impacts"),
]
