"""
Open what the Swift port made, with the PC client's own code.

    swift test                       # writes build/made-on-iphone.json
    py -3 tools/check_on_pc.py <SecretSpace-Client-Windows>/sourceFiles [made-on-iphone.json [iphone-pq-made.json]]

Also the post-quantum keys, hybrid wraps, (step 2a) key_sig_pq
signatures on vault keys, (step 2b) change-log seals and (5.0) the
fingerprints v2 made on the iPhone's core.
"""
import base64
import json
import os
import sys

sys.path.insert(0, sys.argv[1])
import account_crypto as ac                                    # noqa: E402
import secret_store                                            # noqa: E402
import sync_client                                             # noqa: E402

path = sys.argv[2] if len(sys.argv) > 2 else os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "build", "made-on-iphone.json")
made = json.load(open(path, encoding="utf-8"))
b = lambda k: base64.b64decode(made[k])                        # noqa: E731
secret = ac.parse_secret_key(made["secret_key_text"])
keyset, login, seed = ac.unlock_account(made["username"], made["password"], secret, made["sealed_keyset"])
checks = {
    "keyset opens with the password": keyset == made["keyset"],
    "same login key": login == b("login_key"),
    "same login seed and public key": (seed, ac.login_public_of(seed)) == (b("login_seed"), made["login_public"]),
    "current format": ac.keyset_format(made["sealed_keyset"]) is ac.NOW,
    "wrapped key opens": ac.unwrap_key(keyset, made["wrapped"], b("vault_id"), made["username"]) == b("vault_key"),
    "vault opens": ac.decrypt_vault(b("vault_key"), made["blob"], b("vault_id")) == made["data"],
    "vault header": ac.vault_header(made["blob"])["key_generation"] == 4,
    "name opens": ac.open_vault_name(b("vault_key"), b("vault_id"), made["sealed_name"]) == "Wörk ✓",
    "recovery copy opens": ac.recover_account(made["username"], made["phrase"], made["sealed_recovery"]) == keyset,
    "signature checks": ac.verify(ac.signing_key_of(keyset), b"hello", made["signature"]),
}

# -- 6.0 (DESIGN-SEC-6.0.md): what a login, a new password and a recovery sign on the iPhone
who, nonce, certificate, origin = made["signed_fields"]
for what, signer, key, extra in (
        (ac.LOGIN, base64.b64decode(made["login_public"]), "signed_login", "-"),
        (ac.LOGIN_KEY, ac.signing_key_of(keyset), "signed_login_key", made["login_public"]),
        (ac.RECOVER, ac.signing_key_of(keyset), "signed_recover",
         ac.recover_extra(made["login_public"], made["sealed_keyset"], "copy ✓"))):
    # Checked, not compared: CryptoKit's Ed25519 adds randomness.
    checks[f"signed for {what!r}: the PC finds it right"] = ac.verify(
        signer, ac.login_message(what, who, nonce, certificate, origin, extra), made[key])
checks["the address as the PC signs it"] = origin == sync_client.origin_of("https://Pass.Example.com")

# The iPhone's "device" scheme (5.1.7) in account.json: not a wrong password, the PC asks for the Emergency Kit.
try:
    secret_store.unprotect(made["stored_secret_key"], made["username"], made["password"])
    checks["a Secret Key locked to the iPhone does not open here"] = False
except secret_store.Unavailable:
    checks["a Secret Key locked to the iPhone does not open here"] = made["stored_secret_key"]["scheme"] == "device"

# -- post-quantum (DESIGN-PQC.md §7): keys, signatures and hybrid wraps made on the iPhone's core
from cryptography.hazmat.primitives.asymmetric import mldsa                  # noqa: E402

pq_path = sys.argv[3] if len(sys.argv) > 3 else os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "build", "iphone-pq-made.json")
pq_made = json.load(open(pq_path, encoding="utf-8"))
for n, a in enumerate(pq_made["accounts"]):
    ks, user, fields = a["keyset"], a["username"], a["fields"]
    seeds = ac.pq_seeds(ks)
    checks[f"pq {n}: same seeds"] = (base64.b64encode(seeds[0]).decode(),
                                     base64.b64encode(seeds[1]).decode()) == (a["mlkem_seed"], a["mldsa_seed"])
    pc_fields = ac.sign_pq_keys(ks, user)
    checks[f"pq {n}: same public keys"] = (pc_fields["mlkem_public"], pc_fields["mldsa_public"]) ==         (fields["mlkem_public"], fields["mldsa_public"])
    # Ed25519 off Apple platforms is deterministic (where the tests run); CryptoKit's adds randomness.
    checks[f"pq {n}: Ed25519 pq_sig holds"] = ac.verify(ac.signing_key_of(ks), ac.pq_keys_message(
        user, base64.b64decode(fields["mlkem_public"]), base64.b64decode(fields["mldsa_public"])), fields["pq_sig"])
    try:
        got = ac.verify_pq_keys(ac.signing_key_of(ks), user, fields)
        checks[f"pq {n}: both signatures check (verify_pq_keys)"] = got == (ac.mlkem_public_of(ks), ac.mldsa_public_of(ks))
    except ac.CryptoError as e:
        checks[f"pq {n}: both signatures check (verify_pq_keys): {e}"] = False
    forged = bytearray(base64.b64decode(fields["pq_sig_mldsa"]))
    forged[100] ^= 1
    try:
        ac.verify_pq_keys(ac.signing_key_of(ks), user, dict(fields, pq_sig_mldsa=base64.b64encode(bytes(forged)).decode()))
        checks[f"pq {n}: a changed ML-DSA signature is refused"] = False
    except ac.CryptoError:
        checks[f"pq {n}: a changed ML-DSA signature is refused"] = True
    public = mldsa.MLDSA65PublicKey.from_public_bytes(base64.b64decode(fields["mldsa_public"]))
    try:
        public.verify(base64.b64decode(a["mldsa_hello"]), b"hello")
        checks[f"pq {n}: ML-DSA signature of hello"] = True
    except Exception:
        checks[f"pq {n}: ML-DSA signature of hello"] = False
    for m, w in enumerate(a["wraps"]):
        raw = base64.b64decode(w["wrapped"])
        checks[f"pq {n}.{m}: hybrid wrap (version 3, 1181 bytes) opens"] =             raw[0] == 3 and len(raw) == 1181 and ac.wrap_kind(w["wrapped"]) == "pq" and             ac.unwrap_key(ks, w["wrapped"], base64.b64decode(w["vault_id"]), user) == base64.b64decode(w["vault_key"])
        try:
            ac.unwrap_key(ks, w["wrapped"], base64.b64decode(w["vault_id"]), user + "x")
            checks[f"pq {n}.{m}: not for another member"] = False
        except ac.CryptoError:
            checks[f"pq {n}.{m}: not for another member"] = True

# -- step 2a (DESIGN-PQC.md §11): key_sig / key_sig_pq made on the iPhone's core, checked with the PC's code
import account_sync                                            # noqa: E402

for n, a in enumerate(pq_made["accounts"]):
    ks = a["keyset"]
    for m, k in enumerate(a.get("key_sigs") or []):
        message = account_sync.key_message(k["vault_hex"], k["generation"], k["member"], k["wrapped"], k["signer"])
        mldsa_public = ac.mldsa_public_of(ks)
        checks[f"key sig {n}.{m}: same key message"] = base64.b64encode(message).decode() == k["message"]
        checks[f"key sig {n}.{m}: Ed25519 key_sig checks"] = ac.verify(ac.signing_key_of(ks), message, k["key_sig"])
        checks[f"key sig {n}.{m}: ML-DSA key_sig_pq checks (verify_pq)"] =             len(base64.b64decode(k["key_sig_pq"])) == ac.MLDSA_SIG_LEN and             ac.verify_pq(mldsa_public, message, k["key_sig_pq"])
        forged = bytearray(base64.b64decode(k["key_sig_pq"]))
        forged[100] ^= 1
        other = account_sync.key_message(k["vault_hex"], k["generation"] + 1, k["member"], k["wrapped"], k["signer"])
        checks[f"key sig {n}.{m}: a changed signature, another generation or key is refused"] = not (
            ac.verify_pq(mldsa_public, message, base64.b64encode(bytes(forged)).decode())
            or ac.verify_pq(mldsa_public, other, k["key_sig_pq"])
            or ac.verify_pq(ac.mldsa_public_of(ac.new_keyset()), message, k["key_sig_pq"]))
    checks[f"key sig {n}: some were made"] = bool(a.get("key_sigs"))

# -- step 2b (DESIGN-PQC.md §13): change-log seals made on the iPhone's core, checked with the PC's changelog code
import changelog                                               # noqa: E402

for n, a in enumerate(pq_made["accounts"]):
    ks, user, log = a["keyset"], a["username"], a["change_log"]
    vault_hex, seals = log["vault_hex"], log["seals"]
    lines = [{k: v for k, v in line.items() if k != "hash"} for line in log["lines"]]
    mldsa_key = ac.mldsa_public_of(ks)
    checks[f"seal {n}: the iPhone's lines check (Ed25519) and hash the same"] = all(
        changelog.check(line, vault_hex, ac.signing_key_of(ks)) == changelog.OK
        and changelog.line_hash(vault_hex, line) == got["hash"] for line, got in zip(lines, log["lines"]))
    for m, seal in enumerate(seals):
        checks[f"seal {n}.{m}: same seal message"] = (
            base64.b64encode(changelog.seal_message(vault_hex, seal)).decode() == log["messages"][m])
        checks[f"seal {n}.{m}: id is its signature's hash, kept by seals_of"] = (
            seal["id"] == changelog.seal_id_of(seal["sig_pq"])
            and changelog.seals_of({"change_seals": [seal]}) == [seal])
        checks[f"seal {n}.{m}: ML-DSA-65 seal checks (seal_valid)"] = (
            len(base64.b64decode(seal["sig_pq"])) == ac.MLDSA_SIG_LEN
            and changelog.seal_valid(seal, vault_hex, mldsa_key))
        forged = bytearray(base64.b64decode(seal["sig_pq"]))
        forged[100] ^= 1
        sig = base64.b64encode(bytes(forged)).decode()
        checks[f"seal {n}.{m}: a changed signature, vault, name or key is refused"] = not (
            changelog.seal_valid(dict(seal, sig_pq=sig, id=changelog.seal_id_of(sig)), vault_hex, mldsa_key)
            or changelog.seal_valid(seal, "cd" * 16, mldsa_key)
            or changelog.seal_valid(dict(seal, by=user + "x"), vault_hex, mldsa_key)
            or changelog.seal_valid(seal, vault_hex, ac.mldsa_public_of(ac.new_keyset())))
    checks[f"seal {n}: covers two lines, then the third"] = (
        [[c[0] for c in s["covers"]] for s in seals] == [[lines[0]["id"], lines[1]["id"]], [lines[2]["id"]]])
    checks[f"seal {n}: every line post-quantum checked (pq_checked)"] = all(
        changelog.pq_checked(line, seals, vault_hex, mldsa_key) for line in lines)
    checks[f"seal {n}: the PC owes no seal for them (make_seal)"] = (
        changelog.make_seal(ks, vault_hex, user, lines, seals) is None)
    checks[f"seal {n}: merge_seals keeps both, no problems"] = (
        changelog.merge_seals(seals[::-1], log=lines) == changelog.seals_of({"change_seals": seals}) == seals
        and changelog.seal_problems(lines, seals, vault_hex, lambda who: mldsa_key) == [])

# -- 5.0 (DESIGN-PQC.md §14 item 6): the fingerprint v2 the phone reads out, as the PC's code makes it
for n, a in enumerate(pq_made["accounts"]):
    ks = a["keyset"]
    checks[f"fingerprint {n}: v2 is the PC's own_fingerprint"] = a["fingerprint_v2"] == ac.own_fingerprint(ks)
    checks[f"fingerprint {n}: v2 over all four public keys (fingerprint_v2)"] = a["fingerprint_v2"] == ac.fingerprint_v2(
        ac.public_key_of(ks), ac.signing_key_of(ks), ac.mlkem_public_of(ks), ac.mldsa_public_of(ks))
    checks[f"fingerprint {n}: v1 (4.x) is the PC's, and differs"] = a["fingerprint_v1"] == ac.fingerprint(
        ac.public_key_of(ks) + ac.signing_key_of(ks)) != a["fingerprint_v2"]

for name, ok in checks.items():
    print(("PASS " if ok else "FAIL ") + name)
print(f"{sum(checks.values())}/{len(checks)} passed")
sys.exit(0 if all(checks.values()) else 1)
