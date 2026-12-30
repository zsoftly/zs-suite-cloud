"""Reports other mail systems send about the clusters' domains, copied into Suite Cloud.

Stalwart intercepts the DMARC and TLS aggregate reports mailed to ``postmaster@<domain>``,
parses them and keeps them for a month. The hourly fetch copies the ones it has not seen into a
DocType per kind, attributed to the tenant that holds the domain, so a tenant keeps a history longer
than the cluster does and reads it through the tenant API without ever touching the cluster.
"""

import fcntl
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import frappe
from frappe.model.base_document import get_controller
from frappe.model.document import Document
from frappe.utils import add_days, cint, get_datetime, now_datetime

from suite_cloud.cloud_mail.stalwart import StalwartClient, get_client, has_credentials
from suite_cloud.cloud_mail.stalwart.connection import ConnectionInfo, JMAPConnection
from suite_cloud.utils import assert_test_host, get_config, local_datetime, log_exception, utc_iso

DEFAULT_RETENTION_DAYS = 90
REPORT_LOCK_SECONDS = 900  # Longer than the report Job's ten-minute deadline.
REPORT_API_KEY = Path("/run/mail-aggregate-reports/api-key")
RELEASE_MARKERS = {
    "pending.digest",
    "pending.manifest",
    "unverified.digest",
    "flags.json",
    "restore.checkpoint",
    "scrub.pending",
}


def fetch_aggregate_reports() -> dict[str, int]:
    """Bench only. Commit one complete DMARC and TLS cycle or fail without disclosing report data."""

    try:
        state = Path(frappe.get_site_path()).parent / ".corp-erp-release"
        with (
            (state / "volume.lock").open("rb") as volume,
            frappe.cache.lock(
                f"{frappe.local.site}:suite_cloud:aggregate-reports",
                timeout=REPORT_LOCK_SECONDS,
                blocking_timeout=0,
            ) as lock,
        ):
            # The release hooks hold an exclusive flock on the same inode.
            fcntl.flock(volume, fcntl.LOCK_SH | fcntl.LOCK_NB)
            try:
                _check_release_state(state)
                counts = _fetch_cycle(state)
                _check_release_state(state)
                if not lock.owned():
                    raise RuntimeError("Report lock expired")
                if not frappe.in_test:
                    frappe.db.commit()
                return counts
            except Exception:
                frappe.db.rollback()
                raise
    except Exception:
        # Discovery, validation and even rollback errors can carry URLs, SQL or report contents.
        raise RuntimeError("Aggregate report ingestion failed") from None


def _check_release_state(state: Path) -> None:
    # Site scheduler settings are independent of maintenance and are deliberately ignored.
    if frappe.conf.get("maintenance_mode") or frappe.flags.in_migrate:
        raise RuntimeError("Site unavailable")
    if any(entry.name in RELEASE_MARKERS for entry in state.iterdir()):
        raise RuntimeError("Release in progress")
    # A queued Job can outlive its approved release. PostSync writes exactly one digest and LF.
    approved = os.environ["SUITE_CLOUD_REPORTS_APPROVED_DIGEST"]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", approved):
        raise RuntimeError("Invalid release approval")
    if (state / "deployed.digest").read_bytes() != f"{approved}\n".encode("ascii"):
        raise RuntimeError("Unapproved release")


def _report_client(base_url: str, allowed_host: str, pin_api_url: bool) -> StalwartClient:
    """Use only the mounted report key and a fresh session for this cycle."""

    assert_test_host(urlsplit(base_url).hostname)
    token = REPORT_API_KEY.read_bytes().removesuffix(b"\n").decode("ascii")
    if not re.fullmatch(r"[!-~]+", token):
        raise RuntimeError("Invalid report key")
    info = ConnectionInfo(base_url, token=token, pin_api_url=pin_api_url)
    return StalwartClient(JMAPConnection(info, allowed_host=allowed_host))


def _fetch_cycle(state: Path) -> dict[str, int]:
    from suite_cloud.cloud_mail.doctype.dmarc_report.dmarc_report import DMARC_REPORTS
    from suite_cloud.cloud_mail.doctype.tls_report.tls_report import TLS_REPORTS

    host = os.environ["SUITE_CLOUD_REPORTS_ALLOWED_HOST"]
    clusters = frappe.get_all(
        "Stalwart Cluster",
        filters={"enabled": 1, "status": "Active"},
        fields=["name", "base_url", "externally_managed"],
    )
    matches = [row for row in clusters if urlsplit(row.base_url).hostname == host]
    if len(matches) != 1:
        raise RuntimeError("Expected one active report cluster")
    cluster = matches[0]
    client = _report_client(cluster.base_url, host, bool(cluster.externally_managed))
    counts = {"clusters": 1}
    for key, reports in (("dmarc", DMARC_REPORTS), ("tls", TLS_REPORTS)):
        _check_release_state(state)
        counts[key] = reports.copy_new(cluster.name, client, strict=True)
    return counts


@dataclass(frozen=True)
class ReceivedReports:
    """How one kind of report is copied from the clusters, kept and let go.

    The DocType builds a document from one Stalwart object with ``from_stalwart(cluster, obj)``.
    """

    doctype: str
    child_doctypes: tuple[str, ...]
    service: str  # the StalwartClient attribute that lists the objects
    retention_key: str  # the Suite Cloud config key that holds the retention in days

    def fetch_all_clusters(self) -> None:
        """Copies the reports each active cluster holds that are not stored yet.

        One transaction per cluster: a cluster that fails rolls its own work back and is logged,
        while the ones already fetched stay committed.
        """

        clusters = frappe.get_all("Stalwart Cluster", {"enabled": 1, "status": "Active"}, pluck="name")
        for name in clusters:
            cluster = frappe.get_cached_doc("Stalwart Cluster", name)
            if not has_credentials(cluster):
                continue
            try:
                self.fetch(cluster)
            except Exception:
                frappe.db.rollback()
                log_exception(f"{self.doctype} fetch failed for cluster {name}")
                continue
            if not frappe.in_test:
                frappe.db.commit()

    def fetch(self, cluster: Document) -> int:
        """Run the scheduled import using the cluster's management client."""

        return self.copy_new(cluster.name, get_client(cluster), strict=False)

    def copy_new(self, cluster: str, client: StalwartClient, *, strict: bool) -> int:
        """Stores the cluster's reports that are new here; returns how many were added.

        Ids are the only thing asked of the cluster up front, so an hourly run on a cluster with
        nothing new costs one query. The caller owns the transaction; a malformed report is rolled
        back to its savepoint, logged and skipped without losing the rest. The isolated bench
        job instead requires a complete response and propagates failures to the cycle rollback.
        """

        service = getattr(client, self.service)
        stored = set(frappe.get_all(self.doctype, filters={"cluster": cluster}, pluck="stalwart_id"))
        # Deduplicated: an id the cluster lists twice must be stored once, not logged as a failure.
        new_ids = list(dict.fromkeys(id for id in service.iter_ids(strict=strict) if id not in stored))
        objects = service.get_many(new_ids)
        if strict and (len(objects) != len(new_ids) or {obj["id"] for obj in objects} != set(new_ids)):
            raise ValueError("Incomplete report response")
        controller = get_controller(self.doctype)
        savepoint = frappe.scrub(self.doctype)
        added = 0
        for obj in objects:
            if not strict:
                frappe.db.savepoint(savepoint)
            try:
                doc = controller.from_stalwart(cluster, obj)
                if strict and doc.tenant and not _owned_for_report(doc, obj):
                    doc.tenant = None
                doc.insert(ignore_permissions=True)
            except Exception:
                if strict:
                    raise
                frappe.db.rollback(save_point=savepoint)
                log_exception(f"{self.doctype} {obj.get('id')} on {cluster} could not be stored")
                continue
            added += 1
        return added

    def prune_expired(self) -> None:
        """Drops reports whose period ended longer ago than the configured retention.

        Only once the cluster has dropped its copy too: a report deleted here while Stalwart still
        lists it would look new to the next fetch and come straight back.
        """

        expired = {"date_range_end": ["<", add_days(now_datetime(), -self.retention_days())]}
        names = frappe.get_all(self.doctype, {**expired, "expires_at": ["<", now_datetime()]}, pluck="name")
        names += frappe.get_all(self.doctype, {**expired, "expires_at": ["is", "not set"]}, pluck="name")
        self.delete(names)

    def retention_days(self) -> int:
        """The configured retention; anything under a day falls back to the default.

        Settings refuse such a value, but a negative number reaching here would move the cutoff
        into the future and delete the whole history.
        """

        days = cint(get_config(self.retention_key))
        return days if days > 0 else DEFAULT_RETENTION_DAYS

    def detach_domain(self, domain: str) -> None:
        """Called when a Mail Domain goes: its history must not surface for whoever adds it next.

        The reports stay, unattributed, rather than being deleted: the cluster may still list them,
        and a deleted report would be fetched again and attributed to the domain's next holder.
        """

        frappe.db.set_value(self.doctype, {"policy_domain": domain, "tenant": ["is", "set"]}, "tenant", None)

    def delete(self, names: list[str]) -> None:
        if not names:
            return
        for child in self.child_doctypes:
            frappe.db.delete(child, {"parent": ["in", names], "parenttype": self.doctype})
        frappe.db.delete(self.doctype, {"name": ["in", names]})


def _owned_for_report(doc: Document, obj: dict) -> bool:
    """A backlog can predate the current domain holder. Only narrow the controller's attribution."""

    if not (doc.policy_domain and doc.date_range_begin and doc.date_range_end and doc.received_at):
        return False
    if not doc.date_range_begin <= doc.date_range_end <= doc.received_at:
        return False
    if doc.doctype == "TLS Report" and any(p.policy_domain != doc.policy_domain for p in doc.policies):
        return False
    recipients = as_list(obj.get("to"))
    if not recipients:
        return False
    domains = {doc.policy_domain}
    for recipient in recipients:
        if not isinstance(recipient, str) or recipient.count("@") != 1:
            return False
        local, domain = recipient.split("@")
        if local.lower() != "postmaster" or not normalize_domain(domain):
            return False
        domains.add(normalize_domain(domain))

    # Mail Domain.tenant is set only once. Re-adding a domain creates a new ownership interval.
    for domain in sorted(domains):
        holder = frappe.db.get_value(
            "Mail Domain", domain, ["tenant", "cluster", "creation"], as_dict=True, for_update=True
        )
        if not holder or holder.tenant != doc.tenant or holder.cluster != doc.cluster:
            return False
        if not holder.creation or get_datetime(holder.creation) > doc.date_range_begin:
            return False
    return True


def envelope_fields(cluster_name: str, obj: dict, policy_domain: str, attributable: bool = True) -> dict:
    """The fields every received report shares: where it came from, whose domain it is about,
    the message that carried it and the whole object as the cluster answered it.

    ``attributable`` False keeps the report from every tenant, for one whose content names more
    than one domain.
    """

    recipients = [str(address) for address in as_list(obj.get("to"))]
    return {
        "cluster": cluster_name,
        "stalwart_id": obj["id"],
        "policy_domain": policy_domain,
        "tenant": report_tenant(policy_domain, recipients) if attributable else None,
        "subject": obj.get("subject"),
        "sent_to": "\n".join(recipients) or None,
        "received_at": local_datetime(obj.get("receivedAt")),
        "expires_at": local_datetime(obj.get("expiresAt")),
        "report": json.dumps(obj),
    }


def report_tenant(policy_domain: str, recipients: list[str]) -> str | None:
    """The tenant that holds the report's domain, if the report was also addressed to one of that
    tenant's domains; otherwise the report is kept for operators and shown to no tenant.

    The domain comes from the report body, which the sender writes. A genuine reporter mails
    the address the domain's own DMARC or TLS-RPT record names (postmaster@ of the domain), so
    a report naming one tenant's domain but addressed to another's must not reach either.
    Stalwart keeps the To header, not the envelope, so this sorts genuine reports rather than
    authenticating them: reports are unauthenticated by design, and a forged one can always be
    mailed to the domain's own postmaster@.
    """

    # A Mail Domain is named by its domain, so the report's own domain says who holds it.
    tenant = frappe.db.get_value("Mail Domain", policy_domain, "tenant") if policy_domain else None
    addressed = {normalize_domain(r.rpartition("@")[2]) for r in recipients if "@" in r}
    if (
        tenant
        and addressed
        and frappe.db.exists("Mail Domain", {"name": ["in", list(addressed)], "tenant": tenant})
    ):
        return tenant
    return None


def envelope_payload(row) -> dict:
    """The API fields every received report shares; ``row`` is a document or a listing row."""

    return {
        "name": row.name,
        "policy_domain": row.policy_domain,
        "reporter": row.org_name,
        "reporter_email": row.reporter_email,
        "report_id": row.report_id,
        "subject": row.subject,
        "to": row.sent_to.split("\n") if row.sent_to else [],
        "date_range_begin": utc_iso(row.date_range_begin),
        "date_range_end": utc_iso(row.date_range_end),
        "received_at": utc_iso(row.received_at),
    }


def listing_payloads(doctype: str, names: list[str], fields: list[str], build) -> list[dict]:
    """The listing shape of many reports in one query, in the order of ``names``."""

    if not names:
        return []
    rows = frappe.get_all(doctype, filters={"name": ["in", names]}, fields=fields)
    by_name = {row.name: row for row in rows}
    return [build(by_name[n]) for n in names if n in by_name]


def report_window(days) -> tuple:
    """``(since, until)``: the last ``days`` days up to now; ``since`` is None for 0 or unset,
    which means everything the retention still holds."""

    until = now_datetime()
    days = cint(days)
    return (add_days(until, -days) if days > 0 else None), until


# --- parsing ----------------------------------------------------------------------------


def as_list(value) -> list:
    """Stalwart encodes lists as ``{"0": item, "1": item}`` and sets as ``{item: true}``; a JSON
    list is accepted as well."""

    if isinstance(value, dict):
        if all(v is True for v in value.values()):
            return list(value)
        return [value[k] for k in sorted(value, key=lambda k: cint(k))]
    return list(value or [])


def sender_address(value) -> str | None:
    if isinstance(value, dict):
        return value.get("email") or value.get("name")
    return value or None


def normalize_domain(value) -> str:
    return (value or "").strip().lower().rstrip(".")


def lower(value) -> str | None:
    return str(value).lower() if value not in (None, "") else None
