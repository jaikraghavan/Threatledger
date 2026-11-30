"""Business-unit hierarchy (perimeters). All writes go through here and are audited."""

from __future__ import annotations

from typing import Any

from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import ProtectedError

from threatledger.accounts.permissions import can, current_organisation
from threatledger.accounts.roles import Cap
from threatledger.audit.models import Action
from threatledger.audit.services import diff, record, snapshot

from .models import BusinessUnit, descendant_ids


class OrgError(ValueError):
    """A business rule was violated (shown to the user)."""


def _require(user: Any) -> None:
    if not can(user, Cap.MANAGE_SETTINGS):
        raise OrgError("Only administrators can change business units.")


def _check_parent(bu: BusinessUnit, parent: BusinessUnit | None) -> None:
    if parent is None:
        return
    if parent.organisation_id != bu.organisation_id:
        raise ValidationError({"parent": "Parent must belong to the same organisation."})
    if bu.pk and parent.pk in descendant_ids(bu.organisation_id, {bu.pk}):
        raise ValidationError({"parent": "A unit cannot sit inside itself or its own sub-units."})


@transaction.atomic
def create_business_unit(*, user: Any, data: dict[str, Any]) -> BusinessUnit:
    _require(user)
    bu = BusinessUnit(organisation=current_organisation(user), **data)
    _check_parent(bu, bu.parent)
    bu.full_clean()
    bu.save()
    record(Action.CREATE, bu, actor=user, changes=diff({}, snapshot(bu)))
    return bu


@transaction.atomic
def update_business_unit(bu: BusinessUnit, *, user: Any, data: dict[str, Any]) -> BusinessUnit:
    _require(user)
    before = snapshot(bu)
    for key, value in data.items():
        setattr(bu, key, value)
    _check_parent(bu, bu.parent)
    bu.full_clean()
    bu.save()
    changes = diff(before, snapshot(bu))
    if changes:
        record(Action.UPDATE, bu, actor=user, changes=changes)
    return bu


@transaction.atomic
def delete_business_unit(bu: BusinessUnit, *, user: Any) -> None:
    _require(user)
    if bu.children.exists():
        raise OrgError("Move or delete its sub-units first.")
    if bu.members.exists():
        raise OrgError("Remove it from user memberships first.")
    before = snapshot(bu)
    try:
        bu.delete()
    except ProtectedError as exc:
        raise OrgError("It is still used by risks, assets or other records.") from exc
    record(
        Action.DELETE,
        actor=user,
        object_type="org.businessunit",
        object_id=str(before.get("id", "")),
        object_repr=str(before.get("name", "")),
        changes=diff(before, {}),
    )


WORKFLOW_LABELS = {
    "require_evidence_review": "Four-eyes evidence review: new evidence waits for someone other "
    "than the uploader to accept it.",
    "control_status_approval": "Control owners' status changes need approval from a risk manager "
    "before coverage and compliance change.",
}


@transaction.atomic
def set_workflow(org: Any, *, user: Any, values: dict[str, bool]) -> None:
    _require(user)
    from .models import Organisation

    org = Organisation.objects.select_for_update().get(pk=org.pk)
    settings = dict(org.settings or {})
    changes = {}
    for key in Organisation.WORKFLOW_DEFAULTS:
        if key in values:
            before = org.workflow(key)
            settings[key] = bool(values[key])
            if before != settings[key]:
                changes[key] = [before, settings[key]]
    org.settings = settings
    org.save(update_fields=["settings"])
    if changes:
        record(Action.UPDATE, org, actor=user, changes=changes)


# ----------------------------------------------------------------------------- custom fields
MAX_CUSTOM_FIELDS = 30  # per target, keeps forms and exports usable


def _clean_choices(kind: str, raw: Any) -> list[str]:
    from .models import CustomField

    if kind != CustomField.Kind.CHOICE:
        return []
    items = raw if isinstance(raw, list) else str(raw or "").splitlines()
    seen: list[str] = []
    for item in items:
        text = str(item).strip()[:100]
        if text and text not in seen:
            seen.append(text)
    if not seen:
        raise ValidationError({"choices": "List at least one choice, one per line."})
    if len(seen) > 100:
        raise ValidationError({"choices": "At most 100 choices."})
    return seen


@transaction.atomic
def save_custom_field(field: Any, *, user: Any, data: dict[str, Any]) -> Any:
    """Create (``field`` None) or update a custom field definition. ``key`` and ``target``
    are fixed once created so stored values never become orphaned by a rename."""
    from .models import CustomField

    if not can(user, Cap.MANAGE_SETTINGS):
        raise OrgError("Only administrators can change custom fields.")
    org = current_organisation(user)
    creating = field is None
    if creating:
        field = CustomField(organisation=org, target=data["target"], key=data["key"])
        if (
            CustomField.objects.filter(organisation=org, target=field.target).count()
            >= MAX_CUSTOM_FIELDS
        ):
            raise OrgError(f"At most {MAX_CUSTOM_FIELDS} custom fields per object type.")
        if CustomField.objects.filter(
            organisation=org, target=field.target, key=field.key
        ).exists():
            raise ValidationError({"key": "This key is already used for this object type."})
    before = {} if creating else snapshot(field)
    for name in ("label", "kind", "required", "help_text", "order", "active"):
        if name in data:
            setattr(field, name, data[name])
    field.choices = _clean_choices(field.kind, data.get("choices", field.choices))
    field.full_clean(exclude=["organisation"])
    field.save()
    changes = diff(before, snapshot(field))
    changes.pop("created_at", None)
    if changes:
        record(Action.CREATE if creating else Action.UPDATE, field, actor=user, changes=changes)
    return field


@transaction.atomic
def delete_custom_field(field: Any, *, user: Any) -> None:
    """Remove a definition. Stored values stay in each object's ``custom`` JSON (and its
    audit history); re-creating the same key brings them back."""
    if not can(user, Cap.MANAGE_SETTINGS):
        raise OrgError("Only administrators can change custom fields.")
    record(Action.DELETE, field, actor=user, changes=diff(snapshot(field), {}))
    field.delete()
