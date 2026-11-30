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
| 2. Accounts and vaults on the phone, sign-in from a server | core done |
| 3. Sync (the same three-way merge as the PC) | core done |
| 4. The app in SwiftUI: list, details, edit, generator, 2FA codes (typed or scanned) | next |
| 5. A new account on the phone (phone only, or on your server), the Emergency Kit and the 12 words | |
| 6. The desktop's look (its colours, Manrope, cards and tiles, light and dark; the PC's design rules) | |
| 7. Face ID / Touch ID / passcode unlock, the master password sealed in the Secure Enclave | |
| 8. Vaults, sharing, activity, password and recovery, import / export, settings: what Android has | core done |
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

"Core done" means everything behind those screens is in
`Sources/SecretSpaceCore`, ported from the Android app's core (which mirrors
the PC's Python line for line) and tested against the PC's own code; the
screens themselves come with the app.

## What the core does

Everything the Android app 1.0.0 does that is not screens, with the same
names where Swift allows:

| File | What it is (the PC's module) |
|---|---|
| `AccountCrypto`, `JSON`, `Bip39Words` | keys, keysets, vaults, names, the 12 words (`account_crypto`) |
| `Py` | Python's dict and list, truthiness, `str()` and `json.dumps`, byte for byte: hashes and signatures are made of them |
| `Disk`, `Times` | atomic files and backups, usernames, account.json as the PC writes it; dates as the PC shows them |
| `SecretStore` | the Secret Key kept under the master password (`secret_store`, the "password" scheme) |
| `Accounts` | `AccountStore`, `Account`, `VaultFile`: the PC's folder layout, vaults, contacts, the server address (`accounts`) |
| `Entries`, `Changelog`, `Merge` | entries and their history, moves, the signed change log, the three-way merge (`vault`, `moves`, `changelog`, `sync`) |
| `AccountServer` | the server's API v2 over HTTPS, with the server's own certificate pinned (`sync_client`) |
| `VaultSync`, `AccountSync` | one vault's sync; signing in, the list of vaults, sharing, members and roles, key changes, whose key to trust, password change, the membership check after unlock (`account_sync`) |
| `OpenAccount` | an unlocked account as the app shows it: edits, archive, moves, vaults, members, activity, server log, import, auto-purge, Sync with its questions |
| `NewAccount`, `Recovery` | a new account (phone only, or on a server) and its Emergency Kit; recovery with the 12 words, a new phrase; the delay after wrong passwords (`recovery`, `lockout`) |
| `Importers` | CSV and JSON from other password managers, and the PC's CSV / JSON export, byte for byte (`importers`, `weblink`) |
| `Totp`, `Passwords`, `Matching`, `UpdateCheck` | 2FA codes from a secret or a scanned `otpauth://` link; the generator and strength meter; AutoFill suggestions; "is there a newer version" (this repository's releases) |

Left for the app, as they are iPhone things: the Keychain / Secure Enclave
as a Secret Key store and Face ID, the screens, the QR scanner (the camera;
what it reads goes to `Totp`), the clipboard, the AutoFill extension, the
share sheet and file picker for import / export, and opening a release page.
On an iPhone, a private server over HTTP or at a bare IP address also needs
App Transport Security exceptions and the local network permission in the
app's Info.plist.

## How it is kept in step with the PC

`Sources/SecretSpaceCore` is plain Swift: everything that is not iPhone UI,
tested on Linux without a Mac or phone.

- `tools/make_vectors.py` makes test data **with the PC app's own code**;
  `Tests/SecretSpaceCoreTests/vectors.json` is that data, and the Swift tests
  must reproduce every byte of it.
- `tools/make_merge_vectors.py` does the same for the merge, entry history,
  the change log and moves (`merge-vectors.json`, 169 merges and every way to
  resolve each), with counters in place of the clock and fresh ids on both
  sides, so every value is compared exactly.
- `tools/check_on_pc.py` goes the other way: the PC's code opens what the
  Swift code made (`build/made-on-iphone.json`, written by `swift test`).
- `tools/lab_server.py` starts a real SecretSpace Server over HTTPS with a
  certificate of its own, fills it from the PC's code (alice, bob, carol and
  more, with shared vaults), runs the tests against it, and lets them ask the
  PC's code to act in between (edit, sync, share, remove, describe, import,
  export). At the end the PC's code opens the account folder the Swift core
  wrote. Without it those tests are skipped.
- CI does all of it against the PC app's current `main` on every change and
  once a week (`SECRETSPACE_LAB_REQUIRED=1`: a lab that did not start fails).

The certificate pinning: on Apple platforms `AccountServer` uses URLSession
with a delegate that trusts the server's certificate file and nothing else.
FoundationNetworking on Linux has no such delegate, so there the same
requests go through libcurl (`Sources/CCurlShim`, opened at run time) with
that file as the only CA; the tests check that another certificate is
refused.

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
swift test                                                         # core tests (lab tests skipped)
python3 tools/make_vectors.py ../SecretSpace-Client-Windows/sourceFiles        # new test data
python3 tools/make_merge_vectors.py ../SecretSpace-Client-Windows/sourceFiles  # new merge data
python3 tools/lab_server.py ../SecretSpace-Client-Windows/sourceFiles -- swift test   # with the lab
python3 tools/check_on_pc.py ../SecretSpace-Client-Windows/sourceFiles         # the PC opens Swift's output
```

The tools need Python 3 with the PC's `cryptography` (a venv is enough); the
PC's GUI toolkit is not needed.

Development happens without a Mac: Swift and [xtool](https://github.com/xtool-org/xtool)
in a WSL distro of its own (`E:\CLAUDE\SecretSpace-Mobile-Env\ios`, see its
README.txt), kept apart from the rest of the PC:

```bash
wsl -d SecretSpace-iOS --cd /mnt/e/CLAUDE/SecretSpace-iOS -- bash -lc "swift test -j 2 --scratch-path ~/ss-build"
wsl -d SecretSpace-iOS --cd /mnt/e/CLAUDE/SecretSpace-iOS -- bash -lc \
  "~/py/bin/python tools/lab_server.py /mnt/e/CLAUDE/SecretSpace-Client-Windows/sourceFiles -- swift test -j 2 --scratch-path ~/ss-build"
```

## Licence

GPL-3.0, as the rest of SecretSpace. `Sources/CArgon2` keeps its own
licence (CC0 / Apache-2.0), which allows this.
