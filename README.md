# FSI Open Banking JWT & FAPI 2.0 Auditor

Audits Open Banking / Consumer Data Right (CDR) OAuth2 configurations and JWT headers/claims against the **FAPI 2.0 Security Profile**.

## Checks
- Rejects `alg: none` and symmetric `HS*` signing algorithms (requires `PS256` / `ES256`)
- Enforces mTLS certificate-bound sender-constraining (`cnf.x5t#S256`)
- Validates required claims (`iss`, `aud`, `exp`, `jti`) and short token lifetimes (`<= 600s`)
- Validates PKCE `S256` enforcement in OAuth2 server metadata

## Quick Start
```bash
python3 -m fapi_auditor.cli examples/sample_token_config.json
python3 -m unittest discover -s tests -v
```
