from __future__ import annotations

import hashlib
import hmac
import json
import tempfile
import unittest
from pathlib import Path

from hookjar.rules import MockRule, load_rules, verify_hmac_signature


class TestRulesAndSignatures(unittest.TestCase):
    def test_rule_matching(self) -> None:
        prefix_rule = MockRule(path_prefix="/webhooks", methods=["POST"], status=202)
        self.assertTrue(prefix_rule.matches("post", "/webhooks/stripe"))
        self.assertFalse(prefix_rule.matches("GET", "/webhooks/stripe"))
        self.assertFalse(prefix_rule.matches("POST", "/other"))

        exact_rule = MockRule(path_prefix="/health", exact=True)
        self.assertTrue(exact_rule.matches("GET", "/health"))
        self.assertFalse(exact_rule.matches("GET", "/health/live"))

    def test_load_rules_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "hookjar.json"
            cfg.write_text(
                json.dumps(
                    {
                        "rules": [
                            {
                                "path": "/hook",
                                "methods": ["post"],
                                "status": 201,
                                "body": {"created": True},
                                "secret": "s3cr3t",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            rules = load_rules(cfg)
            self.assertEqual(len(rules), 1)
            self.assertEqual(rules[0].methods, ["POST"])
            self.assertEqual(rules[0].status, 201)
            self.assertEqual(rules[0].secret, "s3cr3t")
            self.assertIn("application/json", rules[0].headers["Content-Type"])

    def test_verify_hmac_signature(self) -> None:
        body = b'{"ok":true}'
        secret = "topsecret"
        digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()

        self.assertEqual(verify_hmac_signature(body, [], None), ("none", ""))
        self.assertEqual(verify_hmac_signature(body, [], secret), ("missing", ""))
        self.assertEqual(
            verify_hmac_signature(body, [("X-Hub-Signature-256", f"sha256={digest}")], secret),
            ("verified", "X-Hub-Signature-256"),
        )
        self.assertEqual(
            verify_hmac_signature(body, [("X-Signature-256", digest)], secret),
            ("verified", "X-Signature-256"),
        )
        self.assertEqual(
            verify_hmac_signature(body, [("X-Hub-Signature-256", "sha256=deadbeef")], secret),
            ("mismatch", "X-Hub-Signature-256"),
        )


if __name__ == "__main__":
    unittest.main()
