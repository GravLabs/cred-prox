#!/usr/bin/env python3
"""Package metadata and leak audit for a directory of packed packages.

Usage: python3 build/package-metadata-audit.py <dir-with-nupkgs>

Prints, per .nupkg, the committed metadata fields: id, version, authors,
description, tags, readme, icon, project/license/repository URLs, licence
expression, and release notes. Then scans every entry of every .nupkg and
.snupkg in the directory for three leak classes: internal queue row ids,
machine-home absolute paths, and the seat names of the rig that prepares
releases (the seat-name class is matched through character classes so this
file itself stays free of those names). Printed metadata values pass through
the same redaction so a leak value is never echoed.

Exit shape matches the release sanity loop: 0 clean, 1 leak found (every hit
named by package, entry, and class), 2 instrument error.
"""
import os
import re
import sys
import zipfile

LEAKS = [
    ("row-id", re.compile(rb"qitem-[0-9a-z]")),
    ("home-path", re.compile(rb"/home/[A-Za-z0-9._-]+/|C:\\+Users\\+|/Users/[A-Za-z0-9._-]+/")),
    ("seat-name", re.compile(rb"dev[-_](?:build|review)|design[-_]architect")),
]


def redact(text):
    data = text.encode("utf-8", "replace")
    for _, rx in LEAKS:
        data = rx.sub(b"[REDACTED]", data)
    return data.decode("ascii", "replace")


def field(nuspec, tag):
    m = re.search(rf"<{tag}>(.*?)</{tag}>", nuspec, re.S)
    return m.group(1).strip() if m else ""


def attr(nuspec, tag, name):
    m = re.search(rf"<{tag}[^>]*{name}=\"([^\"]*)\"", nuspec)
    return m.group(1) if m else ""


def main():
    if len(sys.argv) != 2:
        print("instrument error: usage: package-metadata-audit.py <dir-with-nupkgs>")
        return 2
    pkgdir = sys.argv[1]
    if not os.path.isdir(pkgdir):
        print(f"instrument error: not a directory: {pkgdir}")
        return 2
    pkgs = sorted(p for p in os.listdir(pkgdir) if p.endswith((".nupkg", ".snupkg")))
    if not pkgs:
        print(f"instrument error: no packages under {pkgdir}")
        return 2
    status = 0
    for name in pkgs:
        try:
            zf = zipfile.ZipFile(os.path.join(pkgdir, name))
        except (OSError, zipfile.BadZipFile) as exc:
            print(f"instrument error: cannot open {name}: {exc}")
            return 2
        with zf:
            if name.endswith(".nupkg"):
                nuspecs = [n for n in zf.namelist() if n.endswith(".nuspec")]
                if len(nuspecs) != 1:
                    print(f"instrument error: {name} has {len(nuspecs)} nuspecs")
                    return 2
                ns = zf.read(nuspecs[0]).decode("utf-8", "replace")
                print(f"META {name}")
                rows = [
                    ("id", field(ns, "id")),
                    ("version", field(ns, "version")),
                    ("authors", field(ns, "authors")),
                    ("description", field(ns, "description")),
                    ("tags", field(ns, "tags")),
                    ("readme", field(ns, "readme")),
                    ("icon", field(ns, "icon")),
                    ("projectUrl", field(ns, "projectUrl")),
                    ("licenseUrl", field(ns, "licenseUrl")),
                    ("licence", f"{attr(ns, 'license', 'type')} "
                                f"{field(ns, 'license')}".strip()),
                    ("repo", f"{attr(ns, 'repository', 'url')} "
                             f"{attr(ns, 'repository', 'commit')} "
                             f"{attr(ns, 'repository', 'branch')}".strip()),
                    ("releaseNotes", field(ns, "releaseNotes")),
                ]
                for label, value in rows:
                    print(f"  {label}={redact(value[:100])}")
            for entry in zf.infolist():
                if entry.is_dir():
                    continue
                data = zf.read(entry.filename)
                for label, rx in LEAKS:
                    hits = len(rx.findall(data))
                    if hits:
                        print(f"LEAK {name} entry={entry.filename} class={label} hits={hits}")
                        status = 1
    if status == 0:
        print("metadata and leak scan: OK")
    return status


if __name__ == "__main__":
    sys.exit(main())
