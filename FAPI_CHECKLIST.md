# FAPI 2.0 Open Banking Security Checklist

- [x] Asymmetric signing algorithms only (`PS256`, `ES256`, `EdDSA`)
- [x] Explicit `typ` header (`JWT`, `at+jwt`, `oauth-authz-req+jwt`)
- [x] Sender-constrained tokens via mTLS (`cnf.x5t#S256`) or DPoP (`cnf.jkt`)
- [x] Short access token lifetimes (`<= 600s`) with unique `jti`
- [x] PKCE `S256` enforced (`plain` disabled)
- [x] Pushed Authorization Requests (PAR) required
