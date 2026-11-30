# SecretSpace for iPhone

The iPhone app of [SecretSpace](https://github.com/usermaneGermane/SecretSpace-Client-Windows),
a password manager with its own sync server. **Work in progress: not usable yet.**

It will open the same accounts and vaults as the apps for
[Windows](https://github.com/usermaneGermane/SecretSpace-Client-Windows),
[Linux](https://github.com/usermaneGermane/SecretSpace-Client-Linux) and
[Android](https://github.com/usermaneGermane/SecretSpace-Android), and sync
with [SecretSpace Server](https://github.com/usermaneGermane/SecretSpace-Server-Linux)
on your own network.

## Where it is

| Step | State |
|---|---|
| 0. A build environment without a Mac (Swift and xtool on Linux / WSL) | done |
| 1. The cryptography, byte for byte as on the PC | done |
| 2. Accounts and vaults on the phone, sign-in from a server | next |
| 3. Sync (the same three-way merge as the PC) | |
| 4. The app in SwiftUI: list, details, edit, generator, 2FA codes (typed or scanned) | |
| 5. A new account on the phone (phone only, or on your server), the Emergency Kit and the 12 words | |
| 6. The desktop's look (its colours, Manrope, cards and tiles, light and dark; the PC's design rules) | |
| 7. Face ID / Touch ID / passcode unlock, the master password sealed in the Secure Enclave | |
| 8. Vaults, sharing, activity, password and recovery, import / export, settings: what Android has | |
| 9. AutoFill: "Passwords" in iOS settings, filled from SecretSpace (a credential provider extension) | |
| 10. 1.0.0: after a test on a real iPhone | |

The order follows the Android app, which went the same way. Two things are
different on an iPhone:

- the look is the desktop's from the first screen on (as on Android: the PC's
  colours and typeface, never the platform's defaults);
- AutoFill needs an app extension with Apple's AutoFill Credential Provider
  entitlement, and installing on a phone needs an Apple ID. A free Apple ID
  installs for 7 days at a time and may not be given that entitlement; a paid
  Apple Developer account (99 USD a year) is likely needed for step 9 and for
  anything beyond the owner's own phone.

## How it is kept in step with the PC

`Sources/SecretSpaceCore` is plain Swift: everything that is not iPhone UI
(formats, cryptography, later sync), tested on Linux without a Mac or phone.

- `tools/make_vectors.py` makes test data **with the PC app's own code**;
  `Tests/SecretSpaceCoreTests/vectors.json` is that data, and the Swift tests
  must reproduce every byte of it.
- `tools/check_on_pc.py` goes the other way: the PC's code opens what the
  Swift code made (`build/made-on-iphone.json`, written by `swift test`).
- CI does both against the PC app's current `main` on every change and once a
  week.

Libraries: [swift-crypto](https://github.com/apple/swift-crypto) for HKDF,
X25519, Ed25519, AES-GCM and SHA-256 (on an iPhone it is Apple's CryptoKit);
Argon2id is the reference C implementation
([P-H-C/phc-winner-argon2](https://github.com/P-H-C/phc-winner-argon2),
20190702, CC0 / Apache-2.0, in `Sources/CArgon2` with its licence). JSON is
written by the core itself, spelled exactly as Python's `json.dumps` spells
it on the PC.

One known difference: Apple's CryptoKit makes Ed25519 signatures with added
randomness, so on an iPhone a signature is not the PC's byte for byte. Every
Ed25519 verifier (the PC's too) accepts it; the tests compare signatures
byte for byte only off Apple platforms, and check verification everywhere.

## Building

Swift 6 (no Xcode project: a Swift package, which xtool builds into the app):

```bash
swift test                                                         # core tests
py -3 tools/make_vectors.py ../SecretSpace-Client-Windows/sourceFiles   # new test data
py -3 tools/check_on_pc.py ../SecretSpace-Client-Windows/sourceFiles    # the PC opens Swift's output
```

Development happens without a Mac: Swift and [xtool](https://github.com/xtool-org/xtool)
in a WSL distro of its own (`E:\CLAUDE\SecretSpace-Mobile-Env\ios`, see its
README.txt), kept apart from the rest of the PC:

```bash
wsl -d SecretSpace-iOS --cd /mnt/e/CLAUDE/SecretSpace-iOS -- bash -lc "swift test -j 2 --scratch-path ~/ss-build"
```

## Licence

GPL-3.0, as the rest of SecretSpace. `Sources/CArgon2` keeps its own
licence (CC0 / Apache-2.0), which allows this.
