#!/usr/bin/env python3
"""Turn the upstream Image/Release.json into a winject plan.

Release.json is authoritative: it carries the size and SHA-256 of every Rust
program the image ships, plus the ESD and answer-file hashes. Deriving the plan
from it means the SHAs in the plan are the upstream ones, not transcribed by hand.

The service and policy entries come from the change list in Image/README.md.
Keys that have to be read out of a real hive before they can be written blind are
emitted as comments with a TODO marker rather than guessed.
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RELEASE = os.path.join(ROOT, "upstream-source", "Image", "Release.json")
LICENSES = os.path.join(ROOT, "upstream-source", "licenses")
PAYLOAD = sys.argv[1] if len(sys.argv) > 1 else r"F:\s2c\payload"
OUT = os.path.join(ROOT, "plans", "s2c-sv09.plan.tsv")

# Image/README.md item 6, service start types.
SERVICES = [
    ("luafv", "disabled"),
    ("ShellHWDetection", "auto"),
    ("CDPSvc", "auto"),
    ("CDPUserSvc", "auto"),
    ("FrameServer", "demand"),
    ("FrameServerMonitor", "demand"),
    ("P9RdrService", "demand"),
]

def payload_src(payload_dir, target):
    """amd64 and the SysWOW64 forwarders share a basename but are different binaries,
    so the extracted payloads are kept in a per-architecture directory."""
    base = target.split("/")[-1]
    arch = "wow64" if "SysWOW64" in target else "amd64"
    return payload_dir + "\\" + arch + "\\" + base


def main():
    with open(RELEASE, encoding="utf-8") as f:
        rel = json.load(f)

    lines = []
    lines.append("# S2C SV09 deep-customisation plan")
    lines.append("# derived from upstream Image/Release.json (build %s, release %s, %s %s)" % (
        rel["build"], rel["release"], rel["edition"], rel["language"]))
    lines.append("# payload dir: %s" % PAYLOAD)
    lines.append("")
    lines.append("# --- Rust programs (hashes from Release.json) ---")
    missing = []
    for target, meta in rel["programs"].items():
        dst = target.replace("/", "\\")
        src = payload_src(PAYLOAD, target)
        lines.append("file\t%s\t%s\t%s" % (dst, src, meta["sha256"]))
        lines.append("#   source %s, %d bytes%s" % (
            meta["source"], meta["bytes"], ", carried over from " + meta["from"] if meta.get("from") else ""))
        if not os.path.exists(src.replace("\\", "/")):
            missing.append(src)
    lines.append("")
    lines.append("# --- licence texts and notice, per Release item 9 ---")
    lines.append("tree\tProgram Files\\S2C\\licenses\t%s" % LICENSES.replace("/", "\\"))
    lines.append("file\tProgram Files\\S2C\\NOTICE.txt\t%s" % os.path.join(ROOT, "upstream-source", "NOTICE.txt").replace("/", "\\"))
    lines.append("")
    lines.append("# --- service start types, per Release item 6 ---")
    for name, mode in SERVICES:
        lines.append("service\t%s\t%s" % (name, mode))
    lines.append("")
    lines.append("# --- entries that must be confirmed against the live hive first ---")
    lines.append("# TODO EnableVirtualization=0 belongs to the luafv change; locate the value in the")
    lines.append("#      applied image before writing it, the README does not give the key path.")
    lines.append("# TODO camera / cross-device policy removals: delete the values found under")
    lines.append("#      HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows, enumerate them from the image.")
    lines.append("# TODO first-sign-in items that flashed a console window and the Edge entry")
    lines.append("#      pointing at a missing file: enumerate Run/RunOnce from the image.")
    lines.append("")

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print("wrote %s (%d lines)" % (OUT, len(lines)))
    print("programs: %d, services: %d" % (len(rel["programs"]), len(SERVICES)))
    if missing:
        print("payloads not on disk yet (expected before the ISO lands):")
        for m in missing:
            print("  " + m)


if __name__ == "__main__":
    main()
