"""Unit tests for FSI Open Banking JWT & FAPI 2.0 Auditor."""

import json
from pathlib import Path
import unittest

from fapi_auditor.jwt_checks import audit_jwt_payload
from fapi_auditor.oauth_checks import audit_oauth_metadata

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


class TestFapiAuditor(unittest.TestCase):
    def test_sample_non_compliant_bundle_flags_all_gaps(self) -> None:
        bundle = json.loads((EXAMPLES_DIR / "sample_token_config.json").read_text(encoding="utf-8"))
        findings = audit_jwt_payload(bundle["header"], bundle["claims"]) + audit_oauth_metadata(bundle["oauth_metadata"])
        rule_ids = {f.rule_id for f in findings}
        self.assertEqual(
            rule_ids,
            {"FAPI-ALG-002", "FAPI-CLM-001", "FAPI-TTL-001", "FAPI-MTLS-001", "FAPI-PKCE-001", "FAPI-PAR-001"},
        )

    def test_compliant_fapi2_token_and_metadata_passes(self) -> None:
        header = {"alg": "PS256", "typ": "JWT"}
        claims = {
            "iss": "https://auth.bank.example",
            "aud": "https://api.bank.example",
            "iat": 1700000000,
            "exp": 1700000300,
            "jti": "nonce-998877",
            "cnf": {"x5t#S256": "thumbprint-sha256-value"},
        }
        metadata = {
            "code_challenge_methods_supported": ["S256"],
            "require_pushed_authorization_requests": True,
        }
        self.assertEqual(audit_jwt_payload(header, claims), [])
        self.assertEqual(audit_oauth_metadata(metadata), [])


    def test_missing_typ_header_is_flagged(self) -> None:
        header = {"alg": "ES256"}
        claims = {
            "iss": "https://auth.bank.example",
            "aud": "https://api.bank.example",
            "iat": 1700000000,
            "exp": 1700000300,
            "jti": "nonce-1",
            "cnf": {"x5t#S256": "thumbprint"},
        }
        findings = audit_jwt_payload(header, claims)
        self.assertEqual([f.rule_id for f in findings], ["FAPI-TYP-001"])


if __name__ == "__main__":
    unittest.main()
