"""The isolated report Job must reject partial cycles and keep failures private."""

import fcntl
import traceback
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, call, patch

from suite_cloud.cloud_mail import reports, stalwart
from suite_cloud.cloud_mail.doctype.dmarc_report.dmarc_report import DMARC_REPORTS
from suite_cloud.cloud_mail.stalwart import connection
from suite_cloud.cloud_mail.tests.fake_stalwart import FakeStalwart


class TestAggregateReports(TestCase):
    def setUp(self):
        self.server = self.enterContext(FakeStalwart().install())
        self.site = Path(self.enterContext(TemporaryDirectory())) / "mail.test"
        self.state = self.site.parent / ".corp-erp-release"
        self.state.mkdir()
        self.volume = self.state / "volume.lock"
        self.volume.touch()
        self.digest = "sha256:" + "a" * 64
        self.deployed = self.state / "deployed.digest"
        self.deployed.write_text(f"{self.digest}\n")
        self.frappe = self.enterContext(patch.object(reports, "frappe"))
        self.frappe.conf = {"disable_scheduler": 1, "pause_scheduler": 1}
        self.frappe.flags.in_migrate = False
        self.frappe.in_test = False
        self.frappe.local.site = self.site.name
        self.frappe.get_site_path.return_value = str(self.site)
        self.frappe.get_all.side_effect = self.rows
        self.key = self.state.parent / "api-key"
        self.key.write_text("report-test-key\n")
        self.server.add_token("report-test-key")
        self.enterContext(patch.object(reports, "REPORT_API_KEY", self.key))
        self.stored = {}
        self.cluster = Mock()
        self.cluster.name = "cluster.test"
        self.cluster.externally_managed = False
        self.cluster.doctype = "Stalwart Cluster"
        self.cluster.base_url = self.server.base_url
        self.cluster.get.return_value = False
        self.cluster.admin_username = self.server.admin_user
        self.cluster.get_password.side_effect = lambda key, **kwargs: (
            self.server.admin_password if key == "admin_password" else None
        )
        self.clusters = [self.cluster]
        self.lock = self.frappe.cache.lock.return_value
        self.controller = self.enterContext(patch.object(reports, "get_controller")).return_value
        self.controller.from_stalwart.return_value.tenant = None
        self.log = self.enterContext(patch.object(reports, "log_exception"))
        self.enterContext(patch.object(stalwart, "verify_tls", return_value=True))
        self.session_store = self.enterContext(patch.object(stalwart, "session_store", return_value=None))
        config = SimpleNamespace(
            environ={
                "SUITE_CLOUD_REPORTS_ALLOWED_HOST": "mail.test",
                "SUITE_CLOUD_REPORTS_APPROVED_DIGEST": self.digest,
            }
        )
        self.enterContext(patch.object(reports, "os", config))

    def rows(self, doctype, fields=None, filters=None, *, pluck=None):
        if doctype == "Stalwart Cluster":
            self.assertEqual(filters, {"enabled": 1, "status": "Active"})
            self.assertEqual(fields, ["name", "base_url", "externally_managed"])
            return self.clusters
        self.assertIsNone(fields)
        self.assertEqual(filters, {"cluster": self.cluster.name})
        self.assertEqual(pluck, "stalwart_id")
        return self.stored.get((doctype, filters["cluster"]), [])

    def assert_cycle_fails(self):
        with self.assertRaisesRegex(RuntimeError, "^Aggregate report ingestion failed$") as error:
            reports.fetch_aggregate_reports()
        trace = "".join(traceback.format_exception(error.exception))
        self.assertNotIn("cluster.test", trace)
        self.assertNotIn("private detail", trace)
        self.assertNotIn("report-test-key", trace)
        self.frappe.db.commit.assert_not_called()
        self.log.assert_not_called()

    def test_only_new_reports_are_copied_with_scheduler_off(self):
        old = self.server._add("DmarcExternalReport", {})
        self.stored["DMARC Report", self.cluster.name] = [old]
        self.server._add("DmarcExternalReport", {})
        self.server._add("TlsExternalReport", {})
        self.assertEqual(reports.fetch_aggregate_reports(), {"clusters": 1, "dmarc": 1, "tls": 1})
        self.assertEqual(
            [method for method, _ in self.server.calls],
            [
                "x:DmarcExternalReport/query",
                "x:DmarcExternalReport/get",
                "x:TlsExternalReport/query",
                "x:TlsExternalReport/get",
            ],
        )
        self.assertEqual(self.controller.from_stalwart.return_value.insert.call_count, 2)
        self.frappe.db.commit.assert_called_once_with()
        self.frappe.db.rollback.assert_not_called()
        self.frappe.cache.lock.assert_called_once_with(
            "mail.test:suite_cloud:aggregate-reports", timeout=900, blocking_timeout=0
        )

    def assert_no_management_access(self):
        self.frappe.get_doc.assert_not_called()
        self.frappe.get_cached_doc.assert_not_called()
        self.cluster.get_password.assert_not_called()
        self.session_store.assert_not_called()

    def test_only_matching_cluster_uses_fresh_mounted_key_each_cycle(self):
        self.clusters.insert(0, SimpleNamespace(name="other.test", base_url="https://other.test"))
        with patch.object(self.server, "_authenticate", wraps=self.server._authenticate) as auth:
            counts = {"clusters": 1, "dmarc": 0, "tls": 0}
            self.assertEqual(reports.fetch_aggregate_reports(), counts)
            self.key.write_text("rotated-test-key")
            self.server.add_token("rotated-test-key")
            self.assertEqual(reports.fetch_aggregate_reports(), counts)
            # One discovery and two report queries per cycle.
            self.assertEqual(
                auth.call_args_list,
                [call("Bearer report-test-key")] * 3 + [call("Bearer rotated-test-key")] * 3,
            )
        self.assert_no_management_access()
        self.controller.from_stalwart.assert_not_called()

    def test_missing_or_duplicate_active_source_fails_before_discovery(self):
        duplicate = SimpleNamespace(name="alias.test", base_url="https://mail.test:443/")
        with patch.object(connection, "http_session_factory") as factory:
            self.clusters = []
            self.assert_cycle_fails()
            self.clusters = [self.cluster, duplicate]
            self.assert_cycle_fails()
            factory.assert_not_called()
        self.assert_no_management_access()

    def test_missing_or_malformed_key_fails_before_discovery(self):
        with patch.object(connection, "http_session_factory") as factory:
            self.key.unlink()
            self.assert_cycle_fails()
            for data in (b"", b" ", b"\n", b"report-test-key\nsecond", b"\x00", b"\xff"):
                self.key.write_bytes(data)
                self.assert_cycle_fails()
            factory.assert_not_called()
        self.assert_no_management_access()

    def test_rejected_key_does_not_fall_back_to_management_access(self):
        self.server.tokens.clear()
        with patch.object(self.server, "_authenticate", wraps=self.server._authenticate) as auth:
            self.assert_cycle_fails()
            auth.assert_called_once_with("Bearer report-test-key")
        self.assert_no_management_access()
        self.frappe.db.rollback.assert_called_once_with()

    def test_partial_query_or_missing_object_fails(self):
        with patch.object(self.server, "_query", return_value={}):
            self.assert_cycle_fails()
        with patch.object(self.server, "_query", return_value={"ids": ["missing"]}):
            self.assert_cycle_fails()
        self.controller.from_stalwart.assert_not_called()

    def test_server_cap_controls_pagination(self):
        ids = [self.server._add("DmarcExternalReport", {}) for _ in range(3)]
        pages = [
            {"position": 0, "limit": 2, "ids": ids[:2], "total": 3},
            {"position": 2, "limit": 2, "ids": ids[2:], "total": 3},
            {"position": 0, "ids": []},
        ]
        with patch.object(self.server, "_query", side_effect=pages):
            self.assertEqual(reports.fetch_aggregate_reports()["dmarc"], 3)
        requests = [args for method, args in self.server.calls if method == "x:DmarcExternalReport/query"]
        self.assertEqual([(r["position"], r["limit"]) for r in requests], [(0, 500), (2, 2)])

    def test_stalled_or_incomplete_pagination_rolls_back(self):
        first = {"position": 0, "limit": 1, "ids": ["first"], "total": 2}
        for page in (
            {"position": 0, "ids": ["second"]},
            {"position": 1, "ids": ["first"]},
            {"position": 1, "ids": [], "total": 2},
            {"position": 1, "ids": [], "limit": 0},
            {"position": 1, "ids": ["second"], "total": 3},
            {"position": 1, "ids": ["second"], "total": 1},
        ):
            with patch.object(self.server, "_query", side_effect=[first, page]):
                self.assert_cycle_fails()
        self.controller.from_stalwart.assert_not_called()

    def test_backlog_requires_continuous_ownership_on_the_source_cluster(self):
        doc = self.controller.from_stalwart.return_value
        doc.cluster = self.cluster.name
        doc.policy_domain = "owner.test"
        doc.date_range_begin = datetime(2026, 1, 2)
        doc.date_range_end = datetime(2026, 1, 3)
        doc.received_at = datetime(2026, 1, 4)
        obj_id = self.server._add("DmarcExternalReport", {"to": {"postmaster@central.test": True}})
        obj = self.server.get("DmarcExternalReport", obj_id)
        valid = dict(tenant="current", cluster=self.cluster.name, creation=datetime(2026, 1, 1))
        owners = {}
        self.frappe.db.get_value.side_effect = lambda _, name, *args, **kwargs: owners.get(name)
        for domain in ("owner.test", "central.test"):
            for change in (
                {},
                {"creation": datetime(2026, 1, 5)},
                {"creation": datetime(2026, 1, 2, 12)},
                {"tenant": "another"},
                {"cluster": "elsewhere.test"},
                {"creation": None},
            ):
                with self.subTest(domain=domain, change=change):
                    owners = dict.fromkeys(("owner.test", "central.test"), SimpleNamespace(**valid))
                    owners[domain] = SimpleNamespace(**(valid | change))
                    doc.tenant = "current"
                    self.assertEqual(reports.fetch_aggregate_reports()["dmarc"], 1)
                    self.assertEqual(doc.tenant, None if change else "current")
        owners = {"owner.test": SimpleNamespace(**valid)}
        for extra in ("postmaster@unknown.test", "malformed", "other@owner.test"):
            obj["to"] = ["postmaster@owner.test", extra]
            doc.tenant = "current"
            self.assertEqual(reports.fetch_aggregate_reports()["dmarc"], 1)
            self.assertIsNone(doc.tenant)

    def test_missing_dates_or_ambiguous_tls_policies_remain_operator_only(self):
        doc = self.controller.from_stalwart.return_value
        doc.doctype = "TLS Report"
        doc.cluster = self.cluster.name
        doc.policy_domain = "owner.test"
        doc.date_range_begin = datetime(2026, 1, 2)
        doc.date_range_end = datetime(2026, 1, 3)
        doc.received_at = datetime(2026, 1, 4)
        self.server._add("TlsExternalReport", {"to": ["postmaster@owner.test"]})
        self.frappe.db.get_value.return_value = SimpleNamespace(
            tenant="current", cluster=self.cluster.name, creation=datetime(2026, 1, 1)
        )
        for policy, received in (
            ("another.test", doc.received_at),
            ("", doc.received_at),
            ("owner.test", None),
        ):
            doc.tenant = "current"
            doc.policies = [SimpleNamespace(policy_domain=name) for name in ("owner.test", policy)]
            doc.received_at = received
            self.assertEqual(reports.fetch_aggregate_reports()["tls"], 1)
            self.assertIsNone(doc.tenant)

    def test_duplicate_ids_are_fetched_once_and_mismatched_results_fail(self):
        item = self.server._add("DmarcExternalReport", {})
        with patch.object(self.server, "_query", side_effect=[{"ids": [item, item]}, {"ids": []}]):
            self.assertEqual(reports.fetch_aggregate_reports()["dmarc"], 1)
        self.assertEqual(self.server.calls[1][1]["ids"], [item])
        self.frappe.db.commit.reset_mock()
        with patch.object(self.server, "_get", return_value={"list": [{"id": "unexpected"}]}):
            self.assert_cycle_fails()
        self.controller.from_stalwart.assert_called_once()

    def test_fetch_and_rollback_failures_do_not_expose_details(self):
        with patch.object(self.server, "_query", side_effect=ValueError("private detail")):
            self.assert_cycle_fails()
            self.frappe.db.rollback.side_effect = ValueError("private detail")
            self.assert_cycle_fails()
        self.assertEqual(self.frappe.db.rollback.call_count, 2)

    def test_release_starting_during_last_insert_blocks_commit(self):
        self.server._add("TlsExternalReport", {})
        self.controller.from_stalwart.return_value.insert.side_effect = lambda **kwargs: (
            self.state / "pending.digest"
        ).touch()
        self.assert_cycle_fails()
        self.frappe.db.rollback.assert_called_once_with()

    def test_rollback_during_last_insert_blocks_commit(self):
        self.server._add("TlsExternalReport", {})
        insert = self.controller.from_stalwart.return_value.insert
        insert.side_effect = lambda **kwargs: self.deployed.write_text("sha256:" + "b" * 64 + "\n")
        self.assert_cycle_fails()
        insert.assert_called_once()
        self.frappe.db.rollback.assert_called_once_with()

    def test_database_failure_rolls_back_the_whole_cycle(self):
        self.server._add("DmarcExternalReport", {})
        self.server._add("TlsExternalReport", {})
        self.controller.from_stalwart.return_value.insert.side_effect = [None, ValueError("private detail")]
        self.assert_cycle_fails()
        self.frappe.db.rollback.assert_called_once_with()
        self.lock.__exit__.assert_called_once()

    def test_scheduled_ingest_still_skips_and_logs_malformed_objects(self):
        self.key.unlink()
        self.server._add("DmarcExternalReport", {})
        self.server._add("DmarcExternalReport", {})
        self.controller.from_stalwart.return_value.insert.side_effect = [ValueError(), None]
        self.assertEqual(DMARC_REPORTS.fetch(self.cluster), 1)
        self.frappe.db.rollback.assert_called_once_with(save_point=self.frappe.scrub.return_value)
        self.log.assert_called_once()

    def test_maintenance_migration_or_pending_release_blocks_fetch(self):
        self.frappe.conf["maintenance_mode"] = 1
        self.assert_cycle_fails()
        self.frappe.conf["maintenance_mode"] = 0
        self.frappe.flags.in_migrate = True
        self.assert_cycle_fails()
        self.frappe.flags.in_migrate = False
        for marker in (
            "pending.digest",
            "pending.manifest",
            "unverified.digest",
            "flags.json",
            "restore.checkpoint",
            "scrub.pending",
        ):
            (self.state / marker).touch()
            self.assert_cycle_fails()
            (self.state / marker).unlink()
        self.assertFalse(self.server.calls)

    def test_missing_or_noncanonical_approval_blocks_cluster_lookup(self):
        key = "SUITE_CLOUD_REPORTS_APPROVED_DIGEST"
        del reports.os.environ[key]
        self.assert_cycle_fails()
        for digest in ("", "sha256:" + "A" * 64, self.digest[:-1], self.digest + "f", self.digest + "\n"):
            with self.subTest(digest=digest):
                reports.os.environ[key] = digest
                self.deployed.write_text(f"{digest}\n")
                self.assert_cycle_fails()
        self.frappe.get_all.assert_not_called()
        self.assertFalse(self.server.calls)

    def test_missing_malformed_or_rolled_back_release_blocks_cluster_lookup(self):
        self.deployed.unlink()
        self.assert_cycle_fails()
        for marker in (
            "sha256:" + "b" * 64 + "\n",
            self.digest,
            self.digest + "\r\n",
            self.digest + "\nextra\n",
        ):
            with self.subTest(marker=marker):
                self.deployed.write_bytes(marker.encode("ascii"))
                self.assert_cycle_fails()
        self.frappe.get_all.assert_not_called()
        self.assertFalse(self.server.calls)

    def test_release_lock_is_nonblocking_and_required(self):
        with self.volume.open("wb") as hook:
            fcntl.flock(hook, fcntl.LOCK_EX)
            self.assert_cycle_fails()
        self.volume.unlink()
        self.assert_cycle_fails()
        self.assertFalse(self.server.calls)

    def test_shared_release_lock_held_through_commit_then_released(self):
        with self.volume.open("wb") as hook:

            def try_hook():
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(hook, fcntl.LOCK_EX | fcntl.LOCK_NB)

            self.frappe.db.commit.side_effect = try_hook
            reports.fetch_aggregate_reports()
            self.frappe.db.commit.assert_called_once_with()
            fcntl.flock(hook, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_lock_contention_and_lost_ownership(self):
        self.lock.__enter__.side_effect = RuntimeError("private detail")
        self.assert_cycle_fails()
        self.assertFalse(self.server.calls)
        self.lock.__enter__.side_effect = None
        self.lock.__enter__.return_value.owned.return_value = False
        self.assert_cycle_fails()
        self.frappe.db.rollback.assert_called_once_with()

    def test_denies_unapproved_origins_before_discovery(self):
        with patch.object(connection, "http_session_factory") as factory:
            with patch.dict(reports.os.environ):
                del reports.os.environ["SUITE_CLOUD_REPORTS_ALLOWED_HOST"]
                self.assert_cycle_fails()
            for url in (
                "http://mail.test",
                "https://other.test",
                "https://mail.test:8080",
                "https://u@mail.test",
            ):
                self.cluster.base_url = url
                self.assert_cycle_fails()
            factory.assert_not_called()

    def test_discovery_cannot_redirect_or_select_an_unapproved_api(self):
        with (
            patch.object(connection, "http_session_factory") as factory,
            patch.object(stalwart, "verify_tls", return_value=False),
        ):
            http = factory.return_value
            http.request.return_value.status_code = 302
            self.assert_cycle_fails()
            self.assertTrue(http.verify)
            self.assertFalse(http.trust_env)
            self.assertFalse(http.request.call_args.kwargs["allow_redirects"])
            http.request.return_value.status_code = 200
            http.request.return_value.json.return_value = {
                **self.server._session(self.server.admin_id),
                "apiUrl": "https://other.test/jmap",
            }
            self.assert_cycle_fails()
            self.assertEqual(http.request.call_count, 2)
