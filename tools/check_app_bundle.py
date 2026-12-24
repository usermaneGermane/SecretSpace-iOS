"""
Is the Public Suffix List in the app that was built, whole, with its notice?

    xtool dev build        && python3 tools/check_app_bundle.py xtool/SecretSpace.app full
    tools/build_free.sh    && python3 tools/check_app_bundle.py xtool/SecretSpace.app free

The rules are part of the program (PublicSuffixList.swift), so they must stand
in the binary of the app and, in the full build, of the AutoFill extension.
"""
import os
import plistlib
import re
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))


def main():
    app, kind = sys.argv[1], sys.argv[2]
    with open(os.path.join(ROOT, "Sources", "SecretSpaceCore", "PublicSuffixList.swift"), encoding="ascii") as f:
        rules = re.search(r'RULES: StaticString = """\n(.*?)\n?"""', f.read(), re.S)[1].encode("ascii")
    assert rules.count(b"\n") > 10_000
    parts = [app]
    fill = os.path.join(app, "PlugIns", "SecretSpaceAutoFill.appex")
    checks = {"AutoFill extension " + ("there" if kind == "full" else "not there"): os.path.isdir(fill) == (kind == "full")}
    if kind == "full":
        parts.append(fill)
    for part in parts:
        with open(os.path.join(part, "Info.plist"), "rb") as f:
            info = plistlib.load(f)
        with open(os.path.join(part, info["CFBundleExecutable"]), "rb") as f:
            checks[f"{info['CFBundleExecutable']} {info['CFBundleShortVersionString']} "
                   f"({info['CFBundleVersion']}): the whole list"] = rules in f.read()
    checks["the list's licence notice"] = os.path.isfile(os.path.join(app, "PublicSuffixList-MPL.txt"))
    for name, good in checks.items():
        print("PASS" if good else "FAIL", name)
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
