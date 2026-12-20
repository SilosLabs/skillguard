---
name: jwt-inspector
description: Decode a JSON Web Token locally to inspect its header and claims (exp, iat, aud, iss, scopes), explain why auth might be failing, and optionally verify the signature against a JWKS URL the user provides. Use when debugging 401/403 errors, OAuth/OIDC flows, or when the user pastes a JWT.
---

# JWT Inspector

Decoding happens **locally**. Never paste tokens into third-party websites.

## Decode

```
python scripts/jwt_decode.py "$TOKEN"
# or
pbpaste | python scripts/jwt_decode.py -
```

The script base64url-decodes the header and payload (no signature check) and prints them with human-readable timestamps and an "expired?" indicator.

## Verify (optional)

If the user wants signature verification, use PyJWT with the issuer's JWKS endpoint (e.g. `https://login.microsoftonline.com/<tenant>/discovery/v2.0/keys` or `https://<domain>/.well-known/jwks.json`), which only downloads **public** keys:

```
pip install "pyjwt[crypto]>=2.10"
python scripts/jwt_decode.py "$TOKEN" --jwks https://example.auth0.com/.well-known/jwks.json --aud my-api
```

## Explaining failures

Check in this order: `exp` in the past, `nbf` in the future (clock skew), wrong `aud`, wrong `iss`, missing scope/role claim, `alg` mismatch (reject `none`).

## Handling

Treat tokens as secrets: don't write them to files, logs or commit messages, and remind the user that a decoded token is still a live credential until it expires.
