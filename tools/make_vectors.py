"""
Test vectors from the PC client's own code, for the Swift port.

    py -3 tools/make_vectors.py <SecretSpace-Client-Windows>/sourceFiles

writes Tests/SecretSpaceCoreTests/vectors.json. Every value is made by the
PC client's account_crypto.py, so a test that passes here means the iPhone
and the PC agree byte for byte. Run it again when the PC's format changes.
(The same groups as the Android app's tools/make_vectors.py -- the
cryptography, a vault key's signed message, the Secret Key kept on the
device, 2FA codes and the strength meter -- plus how the PC spells JSON,
which the Swift port writes itself.)
"""

import base64
import hashlib
import json
import os
import sys

sys.path.insert(0, sys.argv[1])
import account_crypto as ac                                    # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Tests",
                   "SecretSpaceCoreTests", "vectors.json")
FAST = {"passes": 1, "memory_kib": 64, "lanes": 1}


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def seeded(n):
    """Fixed bytes, so the file only changes when the format does."""
    return hashlib.sha256(b"secretspace vectors|" + str(n).encode()).digest()


def keyset(n):
    return {"x25519_private": b64(seeded(n)),
            "personal_vault_key": b64(seeded(n + 1)),
            "ed25519_seed": b64(seeded(n + 2)),
            "recovery_proof": b64(seeded(n + 3))}


v = {"source": "SecretSpace-Client-Windows sourceFiles/account_crypto.py"}

# -- Argon2id -----------------------------------------------------------------
v["argon2id"] = [
    {"secret": b64(s), "salt": b64(salt), **cost,
     "out": b64(ac.argon2id(s, salt, cost["passes"], cost["memory_kib"],
                            cost["lanes"]))}
    for s, salt, cost in [
        (b"password", seeded(1)[:16], FAST),
        ("pässwörd-ü".encode(), seeded(2)[:16], {"passes": 2, "memory_kib": 256,
                                                   "lanes": 2}),
        (b"", seeded(3)[:16], {"passes": 3, "memory_kib": 64 * 1024,
                               "lanes": 1}),   # the real cost of a new account
    ]]

# -- Secret Key ---------------------------------------------------------------
v["secret_keys"] = [{"raw": b64(seeded(n)[:16]),
                     "text": ac.format_secret_key(seeded(n)[:16])}
                    for n in range(10, 15)]
text = v["secret_keys"][0]["text"]
old_text = ac.OLD.secret_prefix + "-" + text[3:-1] + \
    ac._secret_check_char(seeded(10)[:16], ac.OLD)
v["secret_key_spellings"] = [
    {"text": text.lower().replace("-", " "), "raw": v["secret_keys"][0]["raw"]},
    {"text": old_text, "raw": v["secret_keys"][0]["raw"]}]
bad = []
for typed in ["", "B4-AAAAA", text[:-1], text[:-2] + ("A" if text[-2] != "A" else "B")
              + text[-1], text.replace(text[5], "0", 1), text[:-1] +
              ("A" if text[-1] != "A" else "B")]:
    try:
        ac.parse_secret_key(typed)
    except ac.CryptoError as e:
        bad.append({"text": typed, "error": str(e)})
v["secret_key_errors"] = bad

# -- account keys -------------------------------------------------------------
v["account_keys"] = []
v["login_seeds"] = []        # 6.0: what signs a login
for n, (password, user) in enumerate([("correct horse", "alex"),
                                      ("ﬁancé Ω", "Mária"),   # NFKC changes both
                                      ("x", "a" * 32)]):
    salt, secret = seeded(20 + n)[:16], seeded(30 + n)[:16]
    for fmt in (ac.NOW, ac.OLD):
        auk, login, seed = ac.derive_account_keys(password, secret, user, salt,
                                                  fmt=fmt, **FAST)
        v["account_keys"].append({"password": password, "username": user,
                                  "salt": b64(salt), "secret_key": b64(secret),
                                  "format": fmt.number, **FAST,
                                  "auk": b64(auk), "login_key": b64(login)})
        v["login_seeds"].append({"password": password, "username": user,
                                 "salt": b64(salt), "secret_key": b64(secret),
                                 "format": fmt.number, **FAST,
                                 "login_seed": b64(seed),
                                 "login_public": ac.login_public_of(seed)})

# -- sealed keysets -----------------------------------------------------------
v["keysets"] = []
for n, fmt in enumerate((ac.NOW, ac.OLD)):
    user, password, secret = "alex", "lab-pass-1", seeded(40 + n)[:16]
    salt = seeded(42 + n)[:16]
    ks = keyset(100 + 10 * n)
    if fmt is ac.OLD:
        ks = {"x25519_private": ks["x25519_private"],
              "personal_vault_key": ks["personal_vault_key"]}
    auk, login, seed = ac.derive_account_keys(password, secret, user, salt,
                                              fmt=fmt, **FAST)
    sealed = ac.seal_keyset(auk, ks, salt, ac.KDF_ARGON2ID, FAST["passes"],
                            FAST["memory_kib"], FAST["lanes"])
    if fmt is ac.OLD:       # seal_keyset writes only the current magic
        raw = bytearray(base64.b64decode(sealed))
        header = ac._KEYSET_HEADER.pack(ac.OLD.keyset_magic, ac.OLD.keyset_version,
                                        ac.KDF_ARGON2ID, FAST["memory_kib"],
                                        FAST["passes"], FAST["lanes"], salt)
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        nonce = seeded(44)[:12]
        body = json.dumps(ks, separators=(",", ":"), sort_keys=True).encode()
        sealed = b64(header + nonce + AESGCM(auk).encrypt(nonce, body, header))
    opened, login2, seed2 = ac.unlock_account(user, password, secret, sealed)
    assert (login2, seed2) == (login, seed)
    v["keysets"].append({
        "username": user, "password": password, "secret_key": b64(secret),
        "sealed": sealed, "format": fmt.number, "login_key": b64(login),
        "keyset": opened,
        "public_key": b64(ac.public_key_of(opened)),
        "signing_key": b64(ac.signing_key_of(opened)),
        "fingerprint": ac.account_fingerprint(ac.public_key_of(opened),
                                              ac.signing_key_of(opened)),
        "signature_of_hello": ac.sign(opened, b"hello"),
        "recovery_proof": b64(ac.recovery_proof(opened))})

# -- recovery phrase ----------------------------------------------------------
v["phrases"] = []
for n in range(3):
    entropy = seeded(50 + n)[:16]
    phrase = ac.entropy_to_phrase(entropy)
    ks = keyset(200 + n)
    v["phrases"].append({"entropy": b64(entropy), "phrase": phrase,
                         "username": "alex",
                         "recovery_key": b64(ac.recovery_key(phrase, "alex")),
                         "recovery_key_old": b64(ac.recovery_key(phrase, "alex",
                                                                 ac.OLD)),
                         "sealed_recovery": ac.seal_recovery(phrase, "alex", ks),
                         "keyset": ks})
words = v["phrases"][0]["phrase"].split()
v["phrase_errors"] = []
for typed in [" ".join(words[:11]), " ".join(words[:11] + ["notaword"]),
              " ".join([words[1], words[0]] + words[2:])]:
    try:
        ac.phrase_to_entropy(typed)
        raise SystemExit("expected an error for " + typed)
    except ac.CryptoError as e:
        v["phrase_errors"].append({"phrase": typed, "error": str(e)})

# -- wrapped vault keys, vaults, names ----------------------------------------
owner = v["keysets"][0]["keyset"]
vault_id, vault_key = seeded(60)[:16], seeded(61)
data = {"accounts": [{"id": "e1", "site": "Bänk", "username": "alex",
                      "password": "p€ss \"q\"", "notes": "line1\nline2"}],
        "settings": {"archive_purge_days": 30}}
v["vaults"] = []
for fmt in (ac.NOW, ac.OLD):
    v["vaults"].append({
        "format": fmt.number, "vault_id": b64(vault_id),
        "vault_key": b64(vault_key), "member": "alex",
        "wrapped": ac.wrap_key(ac.public_key_of(owner), vault_key, vault_id,
                               "alex", fmt),
        "blob": ac.encrypt_vault(vault_key, vault_id, 7, data, fmt),
        "key_generation": 7, "data": data,
        "name": "Wörk ✓",
        "sealed_name": ac.seal_vault_name(vault_key, vault_id, "Wörk ✓", fmt)})

# -- an old keyset that still derives two of its secrets ----------------------
old = {"x25519_private": b64(seeded(70)), "personal_vault_key": b64(seeded(71))}
v["completed_keyset"] = {"in": old, "out": ac.complete_keyset(old)}

# -- JSON as the PC writes it (a vault's body, a keyset's body) ---------------
# encrypt_vault: json.dumps(data, separators=(",", ":")); seal_keyset adds
# sort_keys=True. Swift has no json module that spells it the same, so the
# port writes it itself and is held to Python's spelling here.
v["json_dumps"] = []
for value in [data, {"b": 1, "a": [True, False, None], "é": "✓ 🔑"},
              {"zeta": "z", "Alpha": "A", "alpha": "a", "ä": 1, "_": 2},
              [0.1, 1.5, -2.25, 1e16, 1e15, 123456789.123, 1e-05, 0.0001, 5e-324,
               1.7976931348623157e308, -0.0, 0.0, 3.0, 2 ** 53, -(2 ** 63)],
              "ctl \x00\x01\x1f\x7f tab\t \"q\" \\ / end"]:
    v["json_dumps"].append({
        "value": value,
        "plain": json.dumps(value, separators=(",", ":")),
        "sorted": json.dumps(value, separators=(",", ":"), sort_keys=True)})

# -- what a vault key's signature covers (account_sync.key_message) -------------
import account_sync                                            # noqa: E402
v["key_messages"] = []
for n, fmt in enumerate((ac.NOW, ac.OLD)):
    wrapped = v["vaults"][n]["wrapped"]
    for member, signer, generation in [("alex", "alex", 0), ("maria", "alex", 7),
                                       ("bob.smith-2", "Ann Lee", 4294967295)]:
        message = account_sync.key_message(vault_id.hex(), generation, member,
                                           wrapped, signer)
        v["key_messages"].append({
            "vault_hex": vault_id.hex(), "generation": generation, "member": member,
            "wrapped": wrapped, "signer": signer, "message": b64(message),
            "signature": ac.sign(owner, message)})

# -- a Secret Key kept under the master password (secret_store) ----------------
import secret_store                                            # noqa: E402
ac.ARGON2_PASSES, ac.ARGON2_MEMORY_KIB, ac.ARGON2_LANES = 1, 64, 1
v["secret_store"] = [{"username": user, "password": password, "secret": b64(seeded(80 + n)[:16]),
                      "record": secret_store.protect(seeded(80 + n)[:16], user, password,
                                                     secret_store.SCHEME_PASSWORD)}
                     for n, (user, password) in enumerate([("alex", "lab-pass-1"),
                                                          ("Mária", "ﬁancé Ω")])]

# -- 2FA codes (totp.py) and the strength meter (password_generator.py) -------
import totp                                                    # noqa: E402
import password_generator                                      # noqa: E402
v["totp"] = []
for stored in ["JBSWY3DPEHPK3PXP", "jbsw y3dp-ehpk 3pxp====", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
               "otpauth://totp/Bank:me?secret=JBSWY3DPEHPK3PXP&issuer=Bank",
               "otpauth://TOTP/x?SECRET=jbswy3dpehpk3pxp&digits=8&period=60&algorithm=sha-256",
               "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA512&digits=7",
               "otpauth://totp/x?secret=JBSW%20Y3DP+EHPK3PXP&digits=&period=15"]:
    params = totp.parse(stored)
    v["totp"].append({"stored": stored, "digits": params.digits, "period": params.period,
                      "algorithm": params.algorithm, "key": b64(params.key),
                      "codes": [[at, totp.code(params, at), totp.seconds_left(params, at)]
                                for at in (0, 59, 1111111109.5, 1234567890, 2000000000, 20000000000)]})
v["totp_errors"] = [{"stored": t, "error": totp.check(t)} for t in [
    "JBSW1Y3DP8EHPK3PXP", "JBSWY3DPEHPK3PX", "JBSWY3DP", "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP",
    "otpauth://totp/x?issuer=a", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=x", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=9",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0", "   ", "äöü!"]]
v["spaced"] = {d: totp.spaced(d) for d in ["123456", "1234567", "12345678"]}
v["strength"] = [[pw, *password_generator.estimate_strength(pw)] for pw in [
    "", "a", "password", "P@ssw0rd123!", "aaaaaaaaaaaaaaaaaaaa", "abcdefgh", "qwertyuiopqwertyuiop",
    "correct horse battery staple", "Tr0ub4dor&3", "x7$Kp!2qLm#9vR@w", "ünïcödé-pässwörd-✓",
    "123456789", "zxcvbnm", "Summer2026!", "aB3$aB3$aB3$aB3$", "tEmP", "kq8Zr2Wx9Lp4Nv7T"]]

# -- post-quantum (DESIGN-PQC.md): the PC's own groups, the ones every port is held to
sys.path.insert(0, os.path.join(sys.argv[1], "tests", "fixtures"))
import make_pq_vectors                                         # noqa: E402
v.update(make_pq_vectors.groups())
# ... and where the PC keeps them (step 2a on: pq_key_sigs; step 2b: pq_change_seals), the PC's very
# bytes, so this port is held to exactly what the PC's tests are.
with open(os.path.join(sys.argv[1], "tests", "fixtures", "pq-vectors.json"), encoding="utf-8") as f:
    v.update({k: g for k, g in json.load(f).items() if k != "source"})
# The groups this file already holds stay byte for byte as they are (their
# random parts would otherwise change on every run); missing ones are added
# at the end (5.0: fingerprint_v2), so the file only grows. Delete the file
# to make every group anew.
if os.path.exists(OUT):
    with open(OUT, encoding="utf-8") as f:
        held = json.load(f)
    v = {**held, **{k: g for k, g in v.items() if k not in held}}

os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    json.dump(v, f, indent=1, ensure_ascii=False)
    f.write("\n")
print("wrote", os.path.normpath(OUT))
