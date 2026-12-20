#!/usr/bin/env python3
import argparse
import base64
import json
import sys
from datetime import datetime, timezone


def b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def fmt_time(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("token")
    ap.add_argument("--jwks")
    ap.add_argument("--aud")
    a = ap.parse_args()
    token = sys.stdin.read().strip() if a.token == "-" else a.token.strip()

    try:
        header_b64, payload_b64, _sig = token.split(".")
    except ValueError:
        sys.exit("Not a JWS compact token (expected three dot-separated parts).")
    header = json.loads(b64url_decode(header_b64))
    payload = json.loads(b64url_decode(payload_b64))

    print("header:", json.dumps(header, indent=2))
    print("payload:", json.dumps(payload, indent=2))
    now = datetime.now(timezone.utc).timestamp()
    for claim in ("iat", "nbf", "exp"):
        if claim in payload:
            print(f"{claim}: {fmt_time(payload[claim])}")
    if "exp" in payload:
        print("EXPIRED" if payload["exp"] < now else f"valid for {int(payload['exp'] - now)}s more")
    if header.get("alg", "").lower() == "none":
        print("WARNING: alg=none - unsigned token, must be rejected by servers")

    if a.jwks:
        import jwt  # PyJWT
        key = jwt.PyJWKClient(a.jwks).get_signing_key_from_jwt(token)
        jwt.decode(token, key.key, algorithms=[header["alg"]], audience=a.aud,
                   options={"verify_aud": bool(a.aud)})
        print("signature: VALID")


if __name__ == "__main__":
    main()
