#!/usr/bin/env bash
# Populate a run directory: per-run sentinel secrets + caller keys (hashed into the host
# config), templated WireMock mappings, and the secret-scan pattern list. Nothing here
# leaves the run dir; the repo keeps only placeholders.
# Slice 4 additions: an HMAC key, an RSA keypair (the JwtAssertion signing PEM, the
# TokenExchange inbound subject-JWT, and the JWKS the host validates it against). The
# subject JWT is signed now with a 6 h expiry so it outlives the 2 h run and the drills.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUN="${1:?usage: init-secrets.sh <run-dir>}"
mkdir -p "$RUN/host-config" "$RUN/wiremock" "$RUN/logs"
KEYFILE="$(mktemp)" || { echo "INIT-FAIL: mktemp for the run keypair"; exit 1; }
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$KEYFILE" 2>/dev/null \
  || { echo "INIT-FAIL: openssl genpkey"; rm -f "$KEYFILE"; exit 1; }
trap 'rm -f "$KEYFILE"' EXIT
python3 -I - "$ROOT" "$RUN" "$KEYFILE" <<'PY'
import base64, hashlib, json, secrets, subprocess, sys, time, pathlib
root, run, keyfile = sys.argv[1], sys.argv[2], sys.argv[3]
def tok(): return "soak-" + secrets.token_hex(16)
pem = pathlib.Path(keyfile).read_text()
secrets_map = {k: tok() for k in
    ["vendor-gen1-key", "vendor-gen2-key", "stream-key", "idp-client-secret", "login-password",
     "hmac-key", "tx-client-secret"]}
secrets_map["jwt-signing-key"] = pem  # the JwtAssertion signing PEM (real key, run-scoped)
keys = {n: tok() for n in ["a", "b", "c"]}
probe = secrets_map["vendor-gen1-key"]
def h(k): return "sha256:" + hashlib.sha256(k.encode()).hexdigest()
def b64url(b: bytes) -> str: return base64.urlsafe_b64encode(b).decode().rstrip("=")
def sign(data: bytes) -> bytes:
    return subprocess.run(["openssl", "dgst", "-sha256", "-sign", keyfile],
                          input=data, stdout=subprocess.PIPE, check=True).stdout
# JWKS modulus for the host-side inbound-token validation stub.
mod = subprocess.run(["openssl", "rsa", "-in", keyfile, "-noout", "-modulus"],
                     stdout=subprocess.PIPE, check=True).stdout.decode().split("=", 1)[1].strip()
n_b64 = b64url(int(mod, 16).to_bytes((int(mod, 16).bit_length() + 7) // 8, "big"))
# Canned inbound subject JWT: the caller presents it, the host validates it against the
# stub JWKS and exchanges it (TokenExchange family, fully offline).
now = int(time.time())
def seg(o): return b64url(json.dumps(o, separators=(",", ":")).encode())
head = seg({"alg": "RS256", "kid": "soak", "typ": "JWT"})
payload = seg({"iss": "soak-idp", "sub": "soak-user-1", "aud": "credprox-soak-inbound",
               "iat": now, "exp": now + 6 * 3600})
subject_jwt = f"{head}.{payload}." + b64url(sign(f"{head}.{payload}".encode()))
# The appsettings template takes the PEM INSIDE a JSON string: escape the newlines, then
# the json.loads gate below proves the result is valid JSON.
conf = pathlib.Path(root, "SoakHost", "appsettings.json").read_text()
conf = (conf.replace("SEC_GEN1", secrets_map["vendor-gen1-key"])
            .replace("SEC_GEN2", secrets_map["vendor-gen2-key"])
            .replace("SEC_STREAM", secrets_map["stream-key"])
            .replace("SEC_IDP", secrets_map["idp-client-secret"])
            .replace("SEC_LOGIN", secrets_map["login-password"])
            .replace("SEC_HMAC", secrets_map["hmac-key"])
            .replace("SEC_TX_SECRET", secrets_map["tx-client-secret"])
            .replace("SEC_JWT_PEM", pem.replace("\n", "\\n"))
            .replace("KEYHASH_A", h(keys["a"]))
            .replace("KEYHASH_B", h(keys["b"]))
            .replace("KEYHASH_C", h(keys["c"])))
json.loads(conf)  # refuse to write broken config
pathlib.Path(run, "host-config", "appsettings.json").write_text(conf)
idp_tok, login_sid = tok(), tok()
jwt_tok, tx_tok = tok(), tok()
kv_val, kv_rotated = tok(), tok()
for m in pathlib.Path(root, "wiremock", "mappings").glob("*.json"):
    body = (m.read_text().replace("IDP-TOKEN-SENTINEL", idp_tok)
                        .replace("LOGIN-SESSION-SENTINEL", login_sid)
                        .replace("JWT-TOKEN-SENTINEL", jwt_tok)
                        .replace("TX-TOKEN-SENTINEL", tx_tok)
                        .replace("JWKS-N", n_b64)
                        .replace("KV-GEN2-SENTINEL", kv_val)
                        .replace("KV-GEN2-ROTATED", kv_rotated))
    pathlib.Path(run, "wiremock", m.name).write_text(body)
pathlib.Path(run, "keys.txt").write_text(json.dumps(
    {"a": keys["a"], "b": keys["b"], "c": keys["c"], "probeSecret": probe,
     "subjectJwt": subject_jwt}))
# The PEM is written wrapped at 64 chars, so the scannable secret is EVERY base64 line
# it carries — a leaked PEM in any product output contains its own lines verbatim.
pem_lines = [ln for ln in pem.splitlines()[1:-1] if ln]
with pathlib.Path(run, "sentinels.txt").open("w") as f:
    # A BLANK line in a grep -F -f pattern file matches EVERY line (measured: one trailing
    # newline turned the hygiene scan into 85k vacuous hits). Write only non-empty single
    # lines: the multi-line PEM entry contributes its own lines (deduped against pem_lines).
    seen = set()
    for v in (list(secrets_map.values()) + list(keys.values())
              + [idp_tok, login_sid, jwt_tok, tx_tok, kv_val, kv_rotated, subject_jwt]
              + pem_lines):
        for line in v.splitlines():
            if line and line not in seen:
                seen.add(line)
                f.write(line + "\n")
print("INIT-SECRETS-DONE")
PY
