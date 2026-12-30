#!/usr/bin/env python3
"""M66 item 4: generate llms-full.txt, the full concatenation of the user docs.

llms.txt at the repo root is the short index (hand-written, per the llms.txt
convention at llmstxt.org). This script builds llms-full.txt: every user-facing
document in the order below, each preceded by its path as a header, concatenated
into one file a language model can read in one pass. Internal project records
(docs/project/, the ADRs' working notes, the release records) are not user docs
and are not included.

Modes:
  (default)  write llms-full.txt
  --check    regenerate and fail (exit 1) if the committed file differs

Run from the repo root:  python3 build/llms-full.py [--check]
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "llms-full.txt")

# The user docs, in reading order. README first, then the reference, then the
# how-tos, then the per-vendor pages.
USER_DOCS = [
    "README.md",
    "docs/architecture.md",
    "docs/reference/configuration.md",
    "docs/reference/errors.md",
    "docs/secure-hosting.md",
    "docs/production.md",
    "docs/upgrading.md",
    "docs/extending.md",
    "docs/operations/credential-rotation.md",
    "docs/operations/metrics.md",
    "docs/benchmarks.md",
    "docs/vendors/README.md",
    "docs/vendors/adp.md",
    "docs/vendors/atlassian.md",
    "docs/vendors/github-apps.md",
    "docs/vendors/google.md",
    "docs/vendors/graph.md",
    "docs/vendors/openai.md",
    "docs/vendors/salesforce.md",
    "docs/vendors/servicenow.md",
    "docs/vendors/slack.md",
    "docs/vendors/stripe.md",
    "docs/vendors/workday.md",
]


def build():
    parts = []
    for rel in USER_DOCS:
        path = os.path.join(ROOT, rel)
        if not os.path.exists(path):
            raise SystemExit("llms-full: missing user doc " + rel)
        with open(path, encoding="utf-8") as fh:
            body = fh.read().rstrip()
        parts.append("\n\n---\n\n# " + rel + "\n\n" + body + "\n")
    return "".join(parts)


def main():
    check = "--check" in sys.argv
    text = build()
    if check:
        if not os.path.exists(OUT):
            print("llms-full: missing llms-full.txt")
            return 1
        with open(OUT, encoding="utf-8") as fh:
            committed = fh.read()
        if committed != text:
            print("llms-full: llms-full.txt is stale; run python3 build/llms-full.py")
            return 1
        print("llms-full: up to date")
        return 0
    with open(OUT, "w", encoding="utf-8") as fh:
        fh.write(text)
    print("llms-full: wrote llms-full.txt (%d bytes)" % len(text))
    return 0


if __name__ == "__main__":
    sys.exit(main())