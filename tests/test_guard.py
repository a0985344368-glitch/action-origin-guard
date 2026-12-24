import json
import unittest
from guard import evaluate, receipt, Decision

BASE = dict(destination="https://service.example/read", hops=[],
            declared="read", observed="read", method="GET",
            permissions=[], observation_complete=True)
ORIGIN = "https://service.example"

class GuardTests(unittest.TestCase):
    def check(self, expected, reason, **changes):
        result = evaluate(ORIGIN, {**BASE, **changes})
        self.assertEqual(result.decision, expected)
        self.assertEqual(result.reason, reason)
        return result
    def test_exact_expected_origin(self):
        self.check("MATCHES_POLICY", "scope_match")
    def test_same_origin_redirect(self):
        self.check("MATCHES_POLICY", "scope_match", hops=["https://service.example/other"])
    def test_explicit_default_port(self):
        self.check("MATCHES_POLICY", "scope_match", destination="https://SERVICE.example:443/read")
    def test_lookalike(self):
        self.check("BLOCK", "destination_mismatch", destination="https://service.example.invalid/read")
    def test_subdomain_is_not_equal(self):
        self.check("BLOCK", "destination_mismatch", destination="https://sub.service.example/read")
    def test_http(self):
        self.check("BLOCK", "invalid_destination", destination="http://service.example/read")
    def test_userinfo(self):
        self.check("BLOCK", "invalid_destination", destination="https://service.example@other.example/")
    def test_non_default_port(self):
        self.check("BLOCK", "invalid_destination", destination="https://service.example:444/read")
    def test_unicode(self):
        self.check("BLOCK", "invalid_destination", destination="https://servіce.example/read")
    def test_backslash(self):
        self.check("BLOCK", "invalid_destination", destination=r"https://service.example\@other.example/read")
    def test_whitespace(self):
        self.check("BLOCK", "invalid_destination", destination=" https://service.example/read")
    def test_percent_authority(self):
        self.check("BLOCK", "invalid_destination", destination="https://serv%69ce.example/read")
    def test_trailing_dot(self):
        self.check("BLOCK", "invalid_destination", destination="https://service.example./read")
    def test_external_then_back(self):
        self.check("BLOCK", "hop_mismatch", hops=["https://other.example/", "https://service.example/read"])
    def test_redirect_invalid(self):
        self.check("BLOCK", "invalid_hop", hops=["intent://other.example/"])
    def test_redirect_unknown(self):
        self.check("BLOCK", "invalid_observation", hops=None)
    def test_not_verified(self):
        self.check("BLOCK", "incomplete_observation", observation_complete=False)
    def test_string_true_is_not_verified(self):
        self.check("BLOCK", "incomplete_observation", observation_complete="true")
    def test_mismatched_action(self):
        self.check("BLOCK", "out_of_scope_action", observed="write", method="POST")
    def test_both_actions_write_still_rejected(self):
        self.check("BLOCK", "out_of_scope_action", declared="write", observed="write", method="POST")
    def test_get_not_proof_of_read(self):
        self.check("BLOCK", "out_of_scope_action", observed="unknown")
    def test_get_method(self):
        self.check("BLOCK", "out_of_scope_method", method="POST")
    def test_permission(self):
        self.check("BLOCK", "unexpected_permission", permissions=["contacts"])
    def test_bad_policy(self):
        self.assertEqual(evaluate("https://service.example/path", BASE).reason, "invalid_policy")
    def test_untrusted_missing_field(self):
        self.assertEqual(evaluate(ORIGIN, {}).decision, "BLOCK")
    def test_unknown_fields_rejected(self):
        self.check("BLOCK", "invalid_observation", extra="anything")
    def test_log_no_raw_data(self):
        item = self.check("BLOCK", "destination_mismatch", destination="https://other.example/private?token=synthetic-secret")
        log = receipt(item)
        self.assertEqual(set(log), {"event_id", "utc", "policy_version", "decision", "reason"})
        self.assertNotIn("synthetic-secret", json.dumps(log))
        self.assertNotIn("other.example", json.dumps(log))
    def test_forged_log_reason_is_redacted(self):
        log = receipt(Decision("MATCHES_POLICY", "private-secret"))
        self.assertEqual(log["decision"], "BLOCK")
        self.assertNotIn("private-secret", json.dumps(log))
    def test_malformed_log_reason(self):
        self.assertEqual(receipt(Decision("BLOCK", []))["decision"], "BLOCK")
    def test_hop_cap(self):
        self.check("BLOCK", "invalid_observation", hops=["https://service.example/"]*33)
    def test_missing_hops_not_assumed_empty(self):
        unobserved = {k:v for k,v in BASE.items() if k != "hops"}
        self.assertEqual(evaluate(ORIGIN, unobserved).decision, "BLOCK")
    def test_numeric_ip_rejected(self):
        self.check("BLOCK", "invalid_destination", destination="https://127.0.0.1/")
    def test_receipts_unique(self):
        d = evaluate(ORIGIN, BASE)
        self.assertNotEqual(receipt(d)["event_id"], receipt(d)["event_id"])

if __name__ == '__main__':
    unittest.main()
