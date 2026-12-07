"""FAPI 2.0 OAuth2 Authorization Server metadata checks."""

from typing import Any, Dict, List

from fapi_auditor.jwt_checks import FapiFinding


def audit_oauth_metadata(metadata: Dict[str, Any]) -> List[FapiFinding]:
    """Validate OAuth2 Authorization Server discovery metadata for FAPI 2.0 compliance."""
    findings: List[FapiFinding] = []
    pkce_methods = set(metadata.get("code_challenge_methods_supported", []))
    if "S256" not in pkce_methods or "plain" in pkce_methods:
        findings.append(
            FapiFinding(
                "FAPI-PKCE-001",
                "high",
                "OAuth2 server must enforce PKCE S256 and disallow 'plain'.",
                "FAPI 2.0 Section 5.3.1.2",
            )
        )

    if not metadata.get("require_pushed_authorization_requests", False):
        findings.append(
            FapiFinding(
                "FAPI-PAR-001",
                "high",
                "Pushed Authorization Requests (PAR) must be required for Open Banking flows.",
                "FAPI 2.0 / RFC 9126",
            )
        )
    return findings
