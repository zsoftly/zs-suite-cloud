"""DMARC and TLS-RPT checks accept the owner's own record while it keeps the cluster's report address."""

from unittest import TestCase
from unittest.mock import patch

from suite_cloud.dns.resolver import report_addresses, verify_dmarc_record, verify_tls_rpt_record

REPORTS = "postmaster@acme.com"


def answers(*per_resolver: list[str]):
    """Patches the resolvers so each one answers with the given TXT strings."""

    return patch("suite_cloud.dns.resolver.answers_from_each_resolver", return_value=list(per_resolver))


class TestDmarcRecordCheck(TestCase):
    def verify(self, *texts: str) -> bool | None:
        with answers(list(texts)):
            return verify_dmarc_record("_dmarc.acme.com", REPORTS)

    def test_suggested_record_passes(self) -> None:
        self.assertTrue(self.verify('"v=DMARC1; p=reject; rua=mailto:postmaster@acme.com"'))

    def test_stricter_owner_record_with_the_report_address_passes(self) -> None:
        self.assertTrue(
            self.verify(
                '"v=DMARC1; p=quarantine; rua=mailto:Postmaster@acme.com!10m,mailto:security@acme.com; '
                'ruf=mailto:security@acme.com; sp=quarantine; adkim=s; aspf=s; pct=100"'
            )
        )

    def test_record_without_the_report_address_fails(self) -> None:
        self.assertFalse(self.verify('"v=DMARC1; p=reject; rua=mailto:security@acme.com"'))

    def test_monitoring_or_partial_policy_fails(self) -> None:
        self.assertFalse(self.verify('"v=DMARC1; p=none; rua=mailto:postmaster@acme.com"'))
        self.assertFalse(self.verify('"v=DMARC1; p=reject; pct=50; rua=mailto:postmaster@acme.com"'))

    def test_two_dmarc_records_fail(self) -> None:
        record = '"v=DMARC1; p=reject; rua=mailto:postmaster@acme.com"'
        self.assertFalse(self.verify(record, record))

    def test_unrelated_text_beside_the_record_is_ignored(self) -> None:
        self.assertTrue(
            self.verify('"site-verification=abc"', '"v=DMARC1; p=reject; rua=mailto:postmaster@acme.com"')
        )

    def test_no_resolver_answer_is_inconclusive(self) -> None:
        with answers():
            self.assertIsNone(verify_dmarc_record("_dmarc.acme.com", REPORTS))


class TestTlsRptRecordCheck(TestCase):
    def verify(self, *texts: str) -> bool | None:
        with answers(list(texts)):
            return verify_tls_rpt_record("_smtp._tls.acme.com", REPORTS)

    def test_record_listing_the_report_address_among_others_passes(self) -> None:
        self.assertTrue(self.verify('"v=TLSRPTv1; rua=mailto:postmaster@acme.com,mailto:security@acme.com"'))

    def test_record_without_the_report_address_fails(self) -> None:
        self.assertFalse(self.verify('"v=TLSRPTv1; rua=mailto:security@acme.com"'))

    def test_https_report_destination_is_not_an_address(self) -> None:
        self.assertEqual(report_addresses("https://reports.example/tls, mailto:A@acme.com"), ["a@acme.com"])
