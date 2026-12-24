"""
The Public Suffix List as the apps carry it, made from the original file.

    py -3 tools/make_public_suffix_list.py <public_suffix_list.dat>

Download the original from https://publicsuffix.org/list/public_suffix_list.dat
(only here, by hand: the app never fetches it). Written, the ones this
repository has a place for:

    core/src/main/resources/secretspace/core/public_suffix_list.txt   (Android)
    Sources/SecretSpaceCore/PublicSuffixList.swift                    (iPhone)

What changes: only the rules stay, of the ICANN and the PRIVATE section
together (autofill treats them the same); non-ASCII names are written in
punycode, as a browser names the site; the lines are sorted as bytes, so the
app finds a rule by halving and needs no table in memory. The licence notice
(MPL-2.0) and the version stay at the top. Both repositories hold the same
rules: the SHA-256 printed at the end is of the rules alone.
"""
import hashlib
import os
import re
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
TEXT = os.path.join(ROOT, "core", "src", "main", "resources", "secretspace", "core", "public_suffix_list.txt")
SWIFT = os.path.join(ROOT, "Sources", "SecretSpaceCore", "PublicSuffixList.swift")


def ascii_label(label):
    return label if label.isascii() else "xn--" + label.encode("punycode").decode("ascii")


def read(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    for needed in ("===BEGIN ICANN DOMAINS===", "===END PRIVATE DOMAINS===", "Mozilla Public", "// VERSION:", "// COMMIT:"):
        if needed not in text:
            sys.exit(f"Not the Public Suffix List: no {needed!r} in it.")
    rules = set()
    for line in text.splitlines():
        rule = line.split()[0] if line.split() else ""           # a rule ends at the first space
        if not rule or rule.startswith("//"):
            continue
        rule = ".".join(ascii_label(part) for part in rule.lower().split("."))
        if not re.fullmatch(r"!?(\*\.)?[a-z0-9_-]+(\.[a-z0-9_-]+)*", rule):
            sys.exit(f"A rule this tool does not know: {line!r}")
        rules.add(rule)
    if len(rules) < 5000:
        sys.exit(f"Only {len(rules)} rules: not the whole list.")
    version, commit = (re.search(rf"^// {k}: (\S+)", text, re.M).group(1) for k in ("VERSION", "COMMIT"))
    return sorted(rules), version, commit


def main():
    rules, version, commit = read(sys.argv[1])
    notice = [
        "This Source Code Form is subject to the terms of the Mozilla Public",
        "License, v. 2.0. If a copy of the MPL was not distributed with this",
        "file, You can obtain one at https://mozilla.org/MPL/2.0/.",
        "",
        "The Public Suffix List, https://publicsuffix.org/ (the original file:",
        "https://publicsuffix.org/list/public_suffix_list.dat).",
        f"VERSION: {version}",
        f"COMMIT: {commit}",
        "Changed for SecretSpace by tools/make_public_suffix_list.py: the rules only",
        "(the ICANN and the PRIVATE section together), in punycode, sorted.",
    ]
    head = "".join(("// " + line).rstrip() + "\n" for line in notice)
    body = "".join(rule + "\n" for rule in rules)
    wrote = 0
    if os.path.isdir(os.path.join(ROOT, "core", "src", "main")):
        os.makedirs(os.path.dirname(TEXT), exist_ok=True)
        with open(TEXT, "w", encoding="ascii", newline="\n") as f:
            f.write(head + body)
        wrote += 1
    if os.path.isdir(os.path.dirname(SWIFT)):
        with open(SWIFT, "w", encoding="ascii", newline="\n") as f:
            f.write(head + "\n"
                    "/// The rules as part of the program: in every build of the app and of its AutoFill\n"
                    "/// extension with nothing to package, and read in place (not copied into memory).\n"
                    "enum PublicSuffixList {\n"
                    f"    static let VERSION = \"{version}\"\n"
                    "    static let RULES: StaticString = \"\"\"\n" + body + "\n\"\"\"\n}\n")
        wrote += 1
    if not wrote:
        sys.exit("Neither the Android nor the iPhone source folder is here.")
    print(f"{len(rules)} rules, {len(body)} bytes, version {version}, sha256 {hashlib.sha256(body.encode()).hexdigest()}")


main()
