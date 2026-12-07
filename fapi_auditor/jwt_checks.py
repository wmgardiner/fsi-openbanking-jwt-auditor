"""FAPI 2.0 JWT header and claim security checks."""

from dataclasses import dataclass
from typing import Any, Dict, List

FAPI_ALLOWED_ALGS = {"PS256", "ES256", "EdDSA"}
MAX_TOKEN_LIFETIME_SECONDS = 600


@dataclass(frozen=True)
class FapiFinding:
    rule_id: str
    severity: str
    message: str
    spec_ref: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "spec_ref": self.spec_ref,
        }


def audit_jwt_payload(header: Dict[str, Any], claims: Dict[str, Any]) -> List[FapiFinding]:
    """Validate decoded JWT header and payload claims against FAPI 2.0."""
    findings: List[FapiFinding] = []
    alg = str(header.get("alg", "")).strip()

    if alg.lower() == "none" or not alg:
        findings.append(
            FapiFinding("FAPI-ALG-001", "critical", "Unsigned JWT ('alg: none' or missing).", "FAPI 2.0 Section 5.4")
        )
    elif alg not in FAPI_ALLOWED_ALGS:
        findings.append(
            FapiFinding(
                "FAPI-ALG-002",
                "critical",
                f"Disallowed JWT signing algorithm '{alg}'; must use PS256, ES256, or EdDSA.",
                "FAPI 2.0 Section 5.4",
            )
        )

    for required in ("iss", "aud", "exp", "jti"):
        if required not in claims or not claims[required]:
            findings.append(
                FapiFinding(
                    "FAPI-CLM-001",
                    "high",
                    f"Missing required FAPI JWT claim '{required}'.",
                    "FAPI 2.0 / RFC 7519",
                )
            )

    if "iat" in claims and "exp" in claims:
        lifetime = int(claims["exp"]) - int(claims["iat"])
        if lifetime > MAX_TOKEN_LIFETIME_SECONDS:
            findings.append(
                FapiFinding(
                    "FAPI-TTL-001",
                    "medium",
                    f"Token lifetime {lifetime}s exceeds FAPI 2.0 600s maximum.",
                    "FAPI 2.0 Section 5.3.2",
                )
            )

    cnf = claims.get("cnf", {})
    if not isinstance(cnf, dict) or not (cnf.get("x5t#S256") or cnf.get("jkt")):
        findings.append(
            FapiFinding(
                "FAPI-MTLS-001",
                "critical",
                "Token is not sender-constrained (missing cnf.x5t#S256 mTLS or cnf.jkt DPoP binding).",
                "FAPI 2.0 Section 5.3.1 / RFC 8705",
            )
        )

    typ = str(header.get("typ", "")).strip()
    if typ not in {"JWT", "at+jwt", "oauth-authz-req+jwt"}:
        findings.append(
            FapiFinding(
                "FAPI-TYP-001",
                "medium",
                f"Unexpected or missing JWT typ header '{typ or 'unset'}'.",
                "RFC 8725 Section 3.11 / FAPI 2.0",
            )
        )

    return findings
