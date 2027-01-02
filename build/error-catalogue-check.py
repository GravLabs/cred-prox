#!/usr/bin/env python3
"""M66 item 2: every credprox.* problem code in src appears in the catalogue.

Greps every "credprox.*" string literal in src, subtracts the metric, event and
claim names (the diagnostics and identity constants, listed below — they are not
problem codes), and requires each remaining code to appear in
docs/reference/errors.md. Fails (exit 1) when a code in src is missing from the
catalogue, or when the catalogue lists a code src no longer emits.

Run from the repo root:  python3 build/error-catalogue-check.py
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
CATALOGUE = os.path.join(ROOT, "docs", "reference", "errors.md")

# Metric, event and claim names that share the credprox.* prefix but are not
# problem codes. Taken from the diagnostics and identity constants in src.
NOT_CODES = {
    "caller", "keyid", "clientid", "credential", "destination", "route",
    "status_class", "reason", "requests", "request.bytes", "response.bytes",
    "usage.input_tokens", "usage.output_tokens", "usage.rejected_reports",
    "usage.read_failures", "certificate.days_to_expiry", "connection", "item",
    "kind", "health.status", "cluster", "throttle.rejected", "throttle.paused",
    "caller_throttle.rejections", "killswitch.rejections", "token.cache",
    "token.fetch.duration", "token.fetches", "tokens",
    "ai.model_rejections", "ai.pool.cooldowns", "ai.pool.skipped",
    "config.generation", "config.reloads", "outcome", "pipeline.duration",
    "problem_code", "requests.refused", "scrub.redactions",
    "ai.pool.exhausted", "position",
    "resilience.circuit_closed", "resilience.circuit_half_opened",
    "resilience.circuit_opened", "resilience.retried",
    "proxied_call", "rejected_call", "certificates", "partition",
    "ai.model_rejections",
}


def codes_in_src():
    found = set()
    for base, _dirs, files in os.walk(SRC):
        for name in files:
            if not name.endswith(".cs"):
                continue
            with open(os.path.join(base, name), encoding="utf-8") as fh:
                for m in re.finditer(r'"(credprox\.[a-z0-9_.]+)"', fh.read()):
                    found.add(m.group(1))
    return found


def codes_in_catalogue():
    with open(CATALOGUE, encoding="utf-8") as fh:
        return set(re.findall(r"`(credprox\.[a-z0-9_.]+)`", fh.read()))


def main():
    src = {c for c in codes_in_src()
           if c[len("credprox."):] not in NOT_CODES}
    cat = codes_in_catalogue()
    missing = sorted(src - cat)
    stale = sorted(cat - src)
    if missing:
        print("error-catalogue: codes in src missing from the catalogue:")
        for c in missing:
            print("  " + c)
        return 1
    if stale:
        print("error-catalogue: catalogue lists codes src no longer emits:")
        for c in stale:
            print("  " + c)
        return 1
    print("error-catalogue: %d codes, catalogue complete" % len(src))
    return 0


if __name__ == "__main__":
    sys.exit(main())