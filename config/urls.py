from django.contrib import admin
from django.urls import include, path

from threatledger.core.admin_site import restrict_admin_to_superusers

restrict_admin_to_superusers(admin.site)

urlpatterns = [
    path("", include("threatledger.core.urls")),
    path("accounts/", include("threatledger.accounts.urls")),
    path("sso/", include("threatledger.accounts.sso_urls")),
    path("scim/v2/", include("threatledger.scim.urls")),
    path("audit/", include("threatledger.audit.urls")),
    path("attack/", include("threatledger.attack.urls")),
    path("risks/", include("threatledger.risks.urls")),
    path("controls/", include("threatledger.controls.urls")),
    path("frameworks/", include("threatledger.frameworks.urls")),
    path("coverage/", include("threatledger.coverage.urls")),
    path("reports/", include("threatledger.reporting.urls")),
    path("audits/", include("threatledger.audits.urls")),
    path("findings/", include("threatledger.findings.urls")),
    path("policies/", include("threatledger.policies.urls")),
    path("org/", include("threatledger.org.urls")),
    path("work/", include("threatledger.work.urls")),
    path("vendors/", include("threatledger.vendors.urls")),
    path("privacy/", include("threatledger.privacy.urls")),
    path("incidents/", include("threatledger.incidents.urls")),
    path("continuity/", include("threatledger.resilience.urls")),
    path("quant/", include("threatledger.quant.urls")),
    path("ebios/", include("threatledger.ebios.urls")),
    path("respond/", include("threatledger.work.respond_urls")),
    path("api/v1/", include("threatledger.api.urls")),
    path("admin/", admin.site.urls),
]

handler403 = "threatledger.core.views.permission_denied"
handler404 = "threatledger.core.views.page_not_found"
handler500 = "threatledger.core.views.server_error"
