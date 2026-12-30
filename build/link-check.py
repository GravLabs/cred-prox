#!/usr/bin/env python3
"""Check that every relative Markdown link in the user docs resolves.

Scans README.md, SECURITY.md, llms.txt, docs/ (recursively) and samples/*/README.md
for relative links and verifies the target exists (file or directory). Anchors and
external URLs are skipped. Exits non-zero and prints each broken link with its
source file and line when one is found.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
SKIP_PREFIXES = ("http://", "https://", "mailto:", "#")


def md_files():
    out = []
    for name in ("README.md", "SECURITY.md", "llms.txt", "AGENTS.md"):
        p = os.path.join(ROOT, name)
        if os.path.exists(p):
            out.append(p)
    for base, dirs, files in os.walk(os.path.join(ROOT, "docs")):
        dirs[:] = [d for d in dirs if d != "project"]
        for f in files:
            if f.endswith(".md"):
                out.append(os.path.join(base, f))
    samples = os.path.join(ROOT, "samples")
    for d in sorted(os.listdir(samples)):
        p = os.path.join(samples, d, "README.md")
        if os.path.exists(p):
            out.append(p)
    p = os.path.join(samples, "README.md")
    if os.path.exists(p):
        out.append(p)
    return out


def main():
    broken = []
    for path in md_files():
        with open(path, encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                for m in LINK_RE.finditer(line):
                    target = m.group(1)
                    if target.startswith(SKIP_PREFIXES):
                        continue
                    target = target.split("#")[0]
                    if not target:
                        continue
                    resolved = os.path.normpath(os.path.join(os.path.dirname(path), target))
                    if not os.path.exists(resolved):
                        broken.append(
                            "%s:%d: %s" % (os.path.relpath(path, ROOT), lineno, target)
                        )
    if broken:
        print("link-check: %d broken link(s)" % len(broken))
        for b in broken:
            print("  " + b)
        return 1
    print("link-check: all relative links resolve")
    return 0


if __name__ == "__main__":
    sys.exit(main())