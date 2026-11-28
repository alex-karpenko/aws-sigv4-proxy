#!/usr/bin/env python3
"""Independent SigV4 reference vectors using only Python's standard library.

Canonical paths/queries are explicit to make encoding expectations reviewable.
Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html
Run from the repository root; Rust tests consume the committed output, not this script.
"""
import hashlib
import hmac
import json
from pathlib import Path

ACCESS = "AKIDEXAMPLE"
SECRET = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
DATE = "20150830T123600Z"
VECTORS = [
    dict(name="s3-preserves-path-and-sorts-duplicate-query", service="s3", method="GET",
         uri="https://s3.us-east-1.amazonaws.com/bucket/a//./b/../c%20d/%25/%E2%98%83?z=last&a=two&a=one&empty=&acl",
         path="/bucket/a//./b/../c%20d/%25/%E2%98%83", query="a=one&a=two&acl=&empty=&z=last", headers=[], body_hex="", token=None),
    dict(name="dynamodb-json-session-token", service="dynamodb", method="POST",
         uri="https://dynamodb.us-east-1.amazonaws.com/", path="/", query="",
         headers=[["content-type", "application/x-amz-json-1.0"], ["x-amz-target", "DynamoDB_20120810.GetItem"]],
         body_hex=b'{"TableName":"Pets","Key":{"id":{"S":"snowman"}}}'.hex(), token="temporary-session-token"),
    dict(name="es-normalizes-and-double-encodes", service="es", method="POST",
         uri="https://search.example.com/index%20name//./_search", path="/index%2520name/_search", query="",
         headers=[["content-type", "application/json"], ["x-meta", " one   two "], ["X-Meta", "three"]],
         body_hex=b'{"query":{"match_all":{}}}'.hex(), token=None),
    dict(name="binary-payload-and-nondefault-port", service="s3", method="PUT",
         uri="http://localhost:4566/bucket/binary", path="/bucket/binary", query="", headers=[],
         body_hex=bytes(range(256)).hex(), token="temporary-session-token"),
    dict(name="query-literal-plus-space-and-empty-duplicates", service="sts", method="GET",
         uri="https://sts.us-east-1.amazonaws.com/?value=a+b&value=a%20b&value=a%2Bb&empty&empty=",
         path="/", query="empty=&empty=&value=a%20b&value=a%20b&value=a%2Bb", headers=[], body_hex="", token=None),
    dict(name="query-percent-encoded-space-and-plus", service="sts", method="GET",
         uri="https://sts.us-east-1.amazonaws.com/?Action=GetCallerIdentity&value=a%20b&value=a%2Bb",
         path="/", query="Action=GetCallerIdentity&value=a%20b&value=a%2Bb", headers=[], body_hex="", token=None),
]

def mac(key, value):
    return hmac.new(key, value.encode(), hashlib.sha256).digest()

for v in VECTORS:
    payload_hash = hashlib.sha256(bytes.fromhex(v["body_hex"])).hexdigest()
    headers = {}
    for name, value in v["headers"]:
        headers.setdefault(name.lower(), []).append(" ".join(value.split()))
    from urllib.parse import urlsplit
    headers["host"] = [urlsplit(v["uri"]).netloc]
    headers["x-amz-content-sha256"] = [payload_hash]
    headers["x-amz-date"] = [DATE]
    if v["token"]:
        headers["x-amz-security-token"] = [v["token"]]
    signed = ";".join(sorted(headers))
    canonical_headers = "".join(f'{name}:{",".join(headers[name])}\n' for name in sorted(headers))
    canonical = "\n".join([v["method"], v["path"], v["query"], canonical_headers, signed, payload_hash])
    scope = f'20150830/us-east-1/{v["service"]}/aws4_request'
    to_sign = "\n".join(["AWS4-HMAC-SHA256", DATE, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    key = mac(mac(mac(mac(("AWS4" + SECRET).encode(), "20150830"), "us-east-1"), v["service"]), "aws4_request")
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    v.update(canonical_request=canonical, expected_hash=payload_hash,
             expected_authorization=f"AWS4-HMAC-SHA256 Credential={ACCESS}/{scope}, SignedHeaders={signed}, Signature={signature}")

Path("tests/fixtures/signing.json").write_text(json.dumps(VECTORS, indent=2) + "\n")
