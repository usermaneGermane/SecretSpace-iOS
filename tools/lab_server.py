"""
A real SecretSpace server with accounts made by the PC client's own code,
for the Swift core's tests -- and afterwards a check, with the PC's code,
of what the iPhone core wrote.

    python3 tools/lab_server.py <SecretSpace-Client-Windows>/sourceFiles -- swift test

1. Starts the server (the PC tests' copy of it) over HTTPS with a
   certificate made here, on a free port.
2. As two PCs: alice, with entries in her personal vault and a vault
   "Team"; bob, who shares his vault "From Bob" with alice as a reader.
3. Writes build/lab/lab.json (address, certificate, alice's details,
   what each vault holds) and runs the command after "--" with
   SECRETSPACE_LAB pointing at it.
4. Opens the phone's account folder with the PC's code, account.json with
   its sealed names (5.1.8, the PC's 5.3.7) as it is: the same vaults,
   nothing left to merge, and the vault the phone made reaches alice's PC.

For the login of 6.0 (LoginServerTests) there are two servers more: a
dishonest one with a certificate of its own that passes every call on to the
real one ("relay_*"), and one that starts as a real 5.4 server with an
account on two devices and then becomes a 6.0 one on the same store ("five_*").
tools/swap_server.py runs beside them, for LoginConnectionTests.
"""

import base64
import copy
import hashlib
import http.client
import http.server
import json
import os
import shutil
import ssl
import subprocess
import sys
import threading

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
LAB = os.path.join(ROOT, "build", "lab")
TOKEN = "lab-token-that-is-long-enough"
PW = "lab pass – ünïcode ✓"
CAROL_PW = "carol's pass"
PCS = {}                     # name -> that account, open on its PC
KITS = {}                    # name -> (password, Secret Key text), for another device of it
AGAIN = iter(range(1, 1 << 30))              # numbers those other devices
SERVER = {}                  # url, ca_file: for a PC that signs in; store: its folder
CONNECTIONS = [0]            # TCP connections the sync server accepted

split = sys.argv.index("--") if "--" in sys.argv else len(sys.argv)
PC = os.path.abspath(sys.argv[1])
COMMAND = sys.argv[split + 1:]
sys.path.insert(0, PC)
sys.path.insert(0, os.path.join(PC, "tests", "sync_server"))
sys.path.insert(0, os.path.join(PC, "tests", "sync_server_old"))

import account_crypto                                              # noqa: E402
import account_sync                                                # noqa: E402
import accounts                                                    # noqa: E402
import changelog                                                   # noqa: E402
import recovery                                                    # noqa: E402
import secretspace_server                                          # noqa: E402
import secretspace_server_5_4_0                                    # noqa: E402
import sync_client                                                 # noqa: E402
import vault                                                       # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import swap_server                                                 # noqa: E402
from swap_server import certificate                                # noqa: E402

# What the PC tests do too: accounts cheap to open, the format unchanged.
account_crypto.ARGON2_MEMORY_KIB = 64
account_crypto.ARGON2_PASSES = 1


def device(name):
    os.environ["SECRETSPACE_DATA_DIR"] = os.path.join(LAB, name, "data")


def add(account, vault_id, site, password, **extra):
    file = account.vault_file(vault_id)
    before = file.load()
    data = copy.deepcopy(before)
    vault.add_account(data, site, "me", password, **extra)
    changelog.record(data, before, account.username, account.keyset, file.hex)
    file.save(data)


def with_server(account, work):
    session = account_sync.logged_in(account)
    try:
        return work(session)
    finally:
        session.logout()


def sync_vault(account, vault_id):
    session = account_sync.AccountSync(account, None, vault_id)
    try:
        local = session.file.load() if session.file.has_file else {"accounts": []}
        result = session.prepare(local)
        if not session.has_work():
            return local
        assert not result.conflicts, result.conflicts
        return session.commit(local)
    finally:
        session.close()


def sync_all(account):
    changes = with_server(account, lambda s: account_sync.reconcile_vaults(account, s))
    for vault_id in with_server(account, lambda s: account_sync.syncable_vaults(account, s)):
        sync_vault(account, vault_id)
    return changes


# ---------------------------------------------------------------------------
# A dishonest server (6.0): what it gets, it tries at the real one
# ---------------------------------------------------------------------------
class Relay(http.server.BaseHTTPRequestHandler):
    """Another server, with a certificate of its own, that passes every call
    on to the real one. ``put_right``: it writes the real server's certificate
    and address into what it passes on, all but the signature."""
    passed, put_right = [], False

    def _go(self):
        size = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(size)) if size else None
        real = SERVER["url"].removeprefix("https://")
        if body and Relay.put_right and "certificate" in body:
            with open(SERVER["ca_file"], encoding="ascii") as f:
                shown = hashlib.sha256(ssl.PEM_cert_to_DER_cert(f.read())).hexdigest()
            body.update(certificate=shown, origin=SERVER["url"])
        conn = http.client.HTTPSConnection(real, timeout=10, context=ssl.create_default_context(
            cafile=SERVER["ca_file"]))
        conn.request(self.command, self.path, json.dumps(body) if body is not None else None,
                     {k: v for k, v in self.headers.items()
                      if k in ("Authorization", "If-Match", "Content-Type", sync_client.CLIENT_HEADER)})
        reply = conn.getresponse()
        data = reply.read()
        conn.close()
        Relay.passed.append([self.command, self.path, body, reply.status])
        self.send_response(reply.status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_DELETE = _go

    def log_message(self, *args):
        pass


def start_relay():
    cert, key = certificate(LAB, "relay")
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Relay)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return {"relay_url": f"https://127.0.0.1:{httpd.server_address[1]}", "relay_ca_file": cert}


# ---------------------------------------------------------------------------
# From 5.x to 6.0: a store that a real 5.4 server wrote
# ---------------------------------------------------------------------------
class App5(account_sync.AccountServer):
    """The calls of SecretSpace 5.4: a login without a signature."""

    def check_api(self):
        self._heard(self.health())

    def login(self, username, login_key, login_seed):
        self.token = self._request("POST", "/v2/login", body={
            "username": username, "login_key": base64.b64encode(login_key).decode()})["session"]
        self._members, self._listed = {}, {}


class Five:
    """One at a time, each on a store of its own; plain http."""
    count, httpd, port, root = 0, None, 0, ""

    @classmethod
    def serve(cls, module):
        if cls.httpd is not None:
            cls.httpd.shutdown()
            cls.httpd.server_close()
        module.Handler.log_message = lambda *args: None
        cls.httpd = module.SyncServer(("127.0.0.1", cls.port), module.Handler)
        cls.port = cls.httpd.server_address[1]          # the same one after the update
        cls.httpd.store = module.Store(os.path.join(cls.root, "store"))
        cls.httpd.token = TOKEN
        os.makedirs(cls.httpd.store.root, exist_ok=True)
        threading.Thread(target=cls.httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        return f"http://127.0.0.1:{cls.port}"

    @classmethod
    def start(cls):
        """fay on devices a and b, with an entry and a second vault, as 5.4 left them."""
        cls.count += 1
        cls.port, cls.root = 0, os.path.join(LAB, f"five-{cls.count}")
        url = cls.serve(secretspace_server_5_4_0)
        real, noted = account_sync.AccountServer, accounts.Account.note_login_known
        account_sync.AccountServer, accounts.Account.note_login_known = App5, lambda self, url: None
        homes = {}
        try:
            for name in ("a", "b"):
                homes[name] = os.path.join(cls.root, name)
                os.environ["SECRETSPACE_DATA_DIR"] = os.path.join(homes[name], "data")
                if name == "a":
                    made = accounts.prepare_account("fay", "fay's pass")
                    fay = made.save()
                    assert account_sync.connect(fay, url, "", TOKEN) == "created"
                    add(fay, None, "Mail", "m41l")
                    add(fay, fay.create_vault("Home").hex, "Router", "r0uter")
                else:
                    fay, _ = account_sync.sign_in(url, "", "fay", "fay's pass", made.secret_key_text)
                sync_all(fay)
        finally:
            account_sync.AccountServer, accounts.Account.note_login_known = real, noted
        return {"url": url, "username": "fay", "password": "fay's pass", "secret_key_text": made.secret_key_text,
                "phrase": made.recovery_phrase, "homes": homes}


def account_file(body):
    """The server's record of an account: the lab server's, or (``five``) the updated one's."""
    store = os.path.join(Five.root, "store") if body.get("five") else SERVER["store"]
    return secretspace_server.AccountStore(store)._account_path(body["who"])


def start_server(cert, key):
    secretspace_server.Handler.log_message = lambda *args: None
    httpd = secretspace_server.SyncServer(("127.0.0.1", 0), secretspace_server.Handler)
    httpd.store = secretspace_server.Store(os.path.join(LAB, "store"))
    httpd.token = TOKEN
    httpd.ssl_context = secretspace_server.tls_context(cert, key)
    os.makedirs(httpd.store.root, exist_ok=True)
    accept = httpd.get_request

    def counted():                     # the connections the apps open (5.1.4: kept ones are reused)
        CONNECTIONS[0] += 1
        return accept()
    httpd.get_request = counted
    threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    return httpd, f"https://127.0.0.1:{httpd.server_address[1]}"


# ---------------------------------------------------------------------------
# The PCs' side of the sync tests: the Swift test asks, the PC's code acts
# ---------------------------------------------------------------------------
def vaults_of(account):
    out = {}
    for vault_id in account.vault_ids():
        file = account.vault_file(vault_id)
        data = file.load() if file.has_file else {"accounts": []}     # an empty vault has no file yet
        checks = [changelog.check(line, file.hex, account.signing_key_for(line["by"]))
                  for line in changelog.lines_of(data)]
        out[file.name] = {"data": data, "log": checks, "role": account.vault_role(vault_id),
                          "gone": bool(account.vault_record(vault_id).get("gone_from_server"))}
    return out


PQ_FIELDS = ("mlkem_public", "mldsa_public", "pq_sig", "pq_sig_mldsa")
REAL_MAKE_SEAL = changelog.make_seal


def to_4_14(keysets, vaults):
    """
    The server and the PCs taken back to what SecretSpace 4.14 left (the
    PC's tests/test_v5.py to_4_14): no PQ keys on the server, every vault key
    wrapped the classic way and signed with Ed25519 only, nothing
    post-quantum remembered on any PC. ``keysets``: {name: keyset} of every
    member (null: that PC's own); ``vaults``: {vault id: its key, base64}
    (null: from a PC that holds it). Returns {vault id: {name: classic
    wrapped key}}, for a phone to take its own files back the same way.
    """
    keysets = {n: ks or PCS[n].keyset for n, ks in keysets.items()}
    store = secretspace_server.AccountStore(SERVER["store"])
    for who in keysets:
        pc_action("drop_pq_keys", {"who": who})
    classic = {}
    for vault_id, key in vaults.items():
        if key is None:
            holder = next(a for a in PCS.values() if vault_id in a.vault_ids())
            key = holder.vault_file(vault_id)._key
        else:
            key = base64.b64decode(key)
        path = store._members_path(vault_id)
        with open(path, encoding="utf-8") as f:
            members = json.load(f)
        generation = int(members.get("key_generation", 0))
        classic[vault_id] = {}
        for who, e in members["members"].items():
            wrapped = account_crypto.wrap_key(account_crypto.public_key_of(keysets[who]), key,
                                              bytes.fromhex(vault_id), who)
            e["wrapped_key"] = wrapped
            e["key_sig"] = account_crypto.sign(keysets[e["key_signer"]], account_sync.key_message(
                vault_id, generation, who, wrapped, e["key_signer"]))
            e.pop("key_sig_pq", None)
            classic[vault_id][who] = wrapped
        with open(path, "w", encoding="utf-8") as f:
            json.dump(members, f)
    for who, account in list(PCS.items()):
        if who not in keysets:
            continue
        device("pc-" + who)
        info = accounts._read_info(who, account.keyset)
        for field in ("pq_published", "pq_keys_seen", "pq_on"):
            info.pop(field, None)
        for vault_id, record in (info.get("vaults") or {}).items():
            record.pop("wrap_kinds", None)
            if who in classic.get(vault_id, {}):
                record["wrapped_key"] = classic[vault_id][who]
        for seen in (info.get("fingerprints_seen") or {}).values():
            seen.pop("mlkem_public", None)
            seen.pop("mldsa_public", None)
        accounts._write_info(who, info, account.keyset)
        PCS[who] = accounts.unlock(who, KITS[who][0])
    return classic


def vault_named(account, name):
    for vault_id in account.vault_ids():
        if account.vault_file(vault_id).name == name:
            return vault_id
    raise KeyError(f"{account.username} has no vault {name!r}")


def pc_action(name, body):
    if name == "carol_edit":
        device("pc-carol")
        carol = PCS["carol"]
        file = carol.vault_file()
        data = file.load()
        before = copy.deepcopy(data)
        for entry in data["accounts"]:
            if entry["site"] == "Mail":
                vault.update_entry(entry, username="mail-from-pc")
            if entry["site"] == "Bank":
                vault.update_entry(entry, password="bank-from-pc")
        changelog.record(data, before, carol.username, carol.keyset, file.hex)
        file.save(data)
        sync_all(carol)
        return {}
    if name == "edit":                 # {who, site, fields}: in the personal vault, then sync
        device("pc-" + body["who"])
        who = PCS[body["who"]]
        file = who.vault_file()
        data = file.load()
        before = copy.deepcopy(data)
        for entry in data["accounts"]:
            if entry["site"] == body["site"]:
                vault.update_entry(entry, **body["fields"])
        changelog.record(data, before, who.username, who.keyset, file.hex)
        file.save(data)
        sync_all(who)
        return {}
    if name == "sync":
        device("pc-" + body["who"])
        sync_all(PCS[body["who"]])
        return {"vaults": vaults_of(PCS[body["who"]])}
    if name in ("carol_sync", "bob_sync"):
        who = name.split("_")[0]
        device("pc-" + who)
        sync_all(PCS[who])                         # sync_vault refuses conflicts
        return {"vaults": vaults_of(PCS[who])}
    if name == "pc_sign_in":           # {who, password, secret_key_text, phrase}: an account made on the phone
        who = body["who"]
        device("pc-" + who)
        account, _ = account_sync.sign_in(SERVER["url"], SERVER["ca_file"], who, body["password"],
                                          body["secret_key_text"])
        sync_all(account)
        PCS[who] = account
        vaults = vaults_of(account)
        device("pc-" + who + "-recovery")              # a PC without the account: the server's copy
        opened = recovery.open_with_phrase(who, body["phrase"], SERVER["url"], SERVER["ca_file"])
        device("pc-" + who)
        return {"vaults": vaults, "fingerprint": account.fingerprint,
                "phrase_opens_it": account_crypto.public_key_of(opened.keyset) ==
                account_crypto.public_key_of(account.keyset)}
    if name == "make_vault":           # {who, name, site, password}: a vault made on a PC, synced
        device("pc-" + body["who"])
        who = PCS[body["who"]]
        made = who.create_vault(body["name"]).hex
        add(who, made, body["site"], body["password"])
        sync_all(who)
        return {}
    if name == "add":                  # {who, name, site, password}: a new entry in a vault on a PC, synced
        device("pc-" + body["who"])
        who = PCS[body["who"]]
        add(who, vault_named(who, body["name"]), body["site"], body["password"])
        sync_all(who)
        return {}
    if name == "delete_vault":         # {who, name}: deleted (or left) on a PC
        device("pc-" + body["who"])
        who = PCS[body["who"]]
        account_sync.delete_vault(who, vault_named(who, body["name"]))
        return {}
    if name == "share":                # {who, name, to, role}
        device("pc-" + body["who"])
        who = PCS[body["who"]]
        with_server(who, lambda s: account_sync.share_vault(
            who, s, vault_named(who, body["name"]), account_sync.lookup_contact(who, s, body["to"]), body["role"]))
        return {}
    if name == "remove":               # {who, name, member}: removed on a PC, with a new key
        device("pc-" + body["who"])
        who = PCS[body["who"]]
        vault_id = vault_named(who, body["name"])
        with_server(who, lambda s: account_sync.change_key(
            who, s, vault_id, who.vault_file(vault_id).load(), remove=[body["member"]]))
        return {}
    if name == "sessions":             # {}: the sessions open on the server (5.1.4: one login per sync)
        folder = os.path.join(secretspace_server.AccountStore(SERVER["store"]).root, "sessions")
        return {"sessions": sorted(os.listdir(folder)) if os.path.isdir(folder) else []}
    if name == "end_sessions":         # {}: every session ends, as when they expire
        folder = os.path.join(secretspace_server.AccountStore(SERVER["store"]).root, "sessions")
        for each in os.listdir(folder) if os.path.isdir(folder) else []:
            os.remove(os.path.join(folder, each))
        return {}
    if name == "connections":          # {}: how many connections the sync server accepted so far
        return {"connections": CONNECTIONS[0]}
    if name == "vault_id":             # {who, name}: the id of that PC's vault of that name
        device("pc-" + body["who"])
        return {"id": vault_named(PCS[body["who"]], body["name"])}
    if name == "members":              # {who, name}: as the server lists them
        device("pc-" + body["who"])
        who = PCS[body["who"]]
        listed = with_server(who, lambda s: s.members(vault_named(who, body["name"])))
        return {"members": sorted(m["username"] for m in listed.get("members") or [])}
    if name == "new_account":          # {who}: an account made on a PC, on the server (PqSyncTests)
        device("pc-" + body["who"])
        password = body["who"] + "'s pass"
        made = accounts.prepare_account(body["who"], password)
        account = made.save()
        assert account_sync.connect(account, SERVER["url"], SERVER["ca_file"], TOKEN) == "created"
        sync_all(account)
        PCS[body["who"]] = account
        KITS[body["who"]] = (password, made.secret_key_text)
        return {"username": body["who"], "password": password, "secret_key_text": made.secret_key_text,
                "fingerprint": account.fingerprint}
    if name == "pq_on":                # {who}: 5.0 has no switch: a sync on that PC publishes the keys if missing
        device("pc-" + body["who"])
        who = PCS[body["who"]]
        sync_all(who)
        return {"outcome": "published" if who.pq_published else "",
                "mlkem_public": base64.b64encode(account_crypto.mlkem_public_of(who.keyset)).decode(),
                "mldsa_public": base64.b64encode(account_crypto.mldsa_public_of(who.keyset)).decode()}
    # -- SecretSpace 6.0 (DESIGN-SEC-6.0.md, LoginServerTests) ----------------------------------
    if name == "login_record":         # {who, five?}: the server's record of the account
        with open(account_file(body), encoding="utf-8") as f:
            return {"record": json.load(f)}
    if name == "forget_login":         # {who, five?, field?}: as a backup from before 6.0: no login signature
        with open(account_file(body), encoding="utf-8") as f:
            record = json.load(f)
        record.pop(body.get("field") or "login_public", None)
        with open(account_file(body), "w", encoding="utf-8") as f:
            json.dump(record, f)
        return {}
    if name == "relay_start":          # {put_right}: the dishonest server forgets what it passed on
        Relay.passed, Relay.put_right = [], bool(body.get("put_right"))
        return {}
    if name == "relay_passed":         # {}: [[method, path, body, status], ...]
        return {"passed": Relay.passed}
    if name == "five_start":           # {}: fay on a real 5.4 server, on two devices
        return Five.start()
    if name == "five_update":          # {}: that server is 6.0 now, on the same store
        Five.serve(secretspace_server)
        return {}
    if name == "public_urls":          # {urls}: what the admin of the updated 5.4 server entered
        Five.httpd.public_urls = tuple(body["urls"])
        return {}
    # -- SecretSpace 5.0 (DESIGN-PQC.md §14, V5Test): a world from before post-quantum ---------
    if name == "drop_pq_keys":         # {who}: the server holds no PQ keys for that account (4.14 never published)
        path = secretspace_server.AccountStore(SERVER["store"])._account_path(body["who"])
        with open(path, encoding="utf-8") as f:
            record = json.load(f)
        for field in PQ_FIELDS:
            record.pop(field, None)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(record, f)
        return {}
    if name == "strip_pq_sigs":        # {vault, names?}: the copies as an app before 4.16 left them: no key_sig_pq
        path = secretspace_server.AccountStore(SERVER["store"])._members_path(body["vault"])
        with open(path, encoding="utf-8") as f:
            members = json.load(f)
        for who, e in members["members"].items():
            if body.get("names") is None or who in body["names"]:
                e["key_sig_pq"] = ""
        with open(path, "w", encoding="utf-8") as f:
            json.dump(members, f)
        return {}
    if name == "sealing":              # {on}: the PCs make change-log seals (off: as an app before 4.17)
        changelog.make_seal = REAL_MAKE_SEAL if body["on"] else (lambda *a, **k: None)
        return {}
    if name == "to_4_14":              # {keysets: {name: keyset|null}, vaults: {id: key b64|null}}: see to_4_14
        return {"classic": to_4_14(body["keysets"], body["vaults"])}
    if name == "wraps":                # {vault}: each member's stored wrapped key, as [first byte, length]
        found = secretspace_server.AccountStore(SERVER["store"])._members_path(body["vault"])
        with open(found, encoding="utf-8") as f:
            members = json.load(f)["members"]
        out = {}
        for who, m in members.items():
            raw = base64.b64decode(m["wrapped_key"])
            out[who] = [raw[0], len(raw)]
        return {"wraps": out}
    # -- post-quantum signatures on vault keys (step 2a, PqSign2Test) ------------
    if name == "change_key":           # {who, name}: Change key on a PC, nobody removed
        device("pc-" + body["who"])
        who = PCS[body["who"]]
        vault_id = vault_named(who, body["name"])
        with_server(who, lambda s: account_sync.change_key(who, s, vault_id, who.vault_file(vault_id).load()))
        return {}
    if name in ("members_get", "members_put"):     # {vault[, members]}: the server's members.json, as a liar edits it
        path = secretspace_server.AccountStore(SERVER["store"])._members_path(body["vault"])
        if name == "members_put":
            with open(path, "w", encoding="utf-8") as f:
                json.dump(body["members"], f)
            return {}
        with open(path, encoding="utf-8") as f:
            return {"members": json.load(f)}
    if name == "record_put":           # {who, fields}: fields of the server's account record replaced
        path = secretspace_server.AccountStore(SERVER["store"])._account_path(body["who"])
        with open(path, encoding="utf-8") as f:
            record = json.load(f)
        record.update(body["fields"])
        with open(path, "w", encoding="utf-8") as f:
            json.dump(record, f)
        return {}
    if name == "pq_signed_by":         # {vault, member, who}: the entry's two signatures, checked by the PC's code
        path = secretspace_server.AccountStore(SERVER["store"])._members_path(body["vault"])
        with open(path, encoding="utf-8") as f:
            members = json.load(f)
        e = members["members"][body["member"]]
        keyset = PCS[body["who"]].keyset
        message = account_sync.key_message(body["vault"], int(members.get("key_generation", 0)), body["member"],
                                           e["wrapped_key"], e["key_signer"])
        return {"signer": e["key_signer"],
                "ed25519": account_crypto.verify(account_crypto.signing_key_of(keyset), message, e.get("key_sig", "")),
                "pq": bool(e.get("key_sig_pq")) and account_crypto.verify_pq(
                    account_crypto.mldsa_public_of(keyset), message, e["key_sig_pq"])}
    if name == "sign_in_again":        # {who, contacts}: the account on a new PC; its vaults and contacts' ML-DSA keys
        who = body["who"]
        device("pc-%s-again-%d" % (who, next(AGAIN)))
        account, _ = account_sync.sign_in(SERVER["url"], SERVER["ca_file"], who, *KITS[who])
        out = {}
        for contact in body.get("contacts") or []:
            seen = account.contact(contact)
            out[contact] = base64.b64encode(seen["mldsa_public"]).decode()                 if seen and seen.get("mldsa_public") else None
        return {"vaults": vaults_of(account), "mldsa": out}
    if name == "wrap_kind_held":       # {who, name}: what that PC holds for the vault: "pq" or "classic"
        device("pc-" + body["who"])
        who = PCS[body["who"]]
        return {"kind": account_crypto.wrap_kind(who.vault_record(vault_named(who, body["name"]))["wrapped_key"])}
    # -- post-quantum seals on the change log (step 2b, PqSealsTests) ------------
    if name == "seals":                # {who, name}: synced, then the vault's seals and log as that PC's changelog sees them
        device("pc-" + body["who"])
        who = PCS[body["who"]]
        sync_all(who)
        vault_id = vault_named(who, body["name"])
        data = who.vault_file(vault_id).load()
        seals = changelog.seals_of(data)
        lines = changelog.lines_of(data)
        return {"seals": seals,
                "valid": [changelog.seal_valid(s, vault_id, who.mldsa_key_for(s["by"])) for s in seals],
                "rows": [[line["by"], changelog.check(line, vault_id, who.signing_key_for(line["by"])),
                          changelog.pq_checked(line, seals, vault_id, who.mldsa_key_for(line["by"]))]
                         for line in lines],
                "problems": [list(p) for p in changelog.seal_problems(lines, seals, vault_id, who.mldsa_key_for)]}
    if name == "note_pq_keys":         # {who, contact}: that PC looks the contact up and keeps its checked PQ keys
        device("pc-" + body["who"])
        who = PCS[body["who"]]

        def look(session):
            keys = account_sync.lookup_contact(who, session, body["contact"])
            if keys["status"] == "new":
                account_sync.trust_contact(who, keys, False)
            else:
                account_sync.note_pq_keys(who, keys)
        with_server(who, look)
        return {"mldsa": bool(who.mldsa_key_for(body["contact"]))}
    if name == "describe":             # {lines, server_lines}: the PC's sentences for them
        sharing_ui = gui_free("sharing_ui")                 # late: it brings the GUI toolkit
        return {"lines": [changelog.describe(line) for line in body.get("lines") or []],
                "server_lines": [sharing_ui.describe_server_line(line) for line in body.get("server_lines") or []]}
    if name == "imports":              # {files: {name: text}, links}: the PC's importers and weblink.clean
        import importers
        import weblink
        out = {}
        folder = os.path.join(LAB, "imports")
        os.makedirs(folder, exist_ok=True)
        for file_name, text in (body.get("files") or {}).items():
            path = os.path.join(folder, file_name)
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(text)
            parsed = importers.parse_import_file(path)
            out[file_name] = {"rows": [list(r) for r in parsed.rows], "dropped": parsed.dropped,
                              "fields": importers.imported_fields(parsed.rows)}
        return {"files": out, "links": [list(weblink.clean(t)) for t in body.get("links") or []]}
    if name == "export":               # {data}: vault.export_csv and export_json, as text
        folder = os.path.join(LAB, "exports")
        os.makedirs(folder, exist_ok=True)
        csv_path, json_path = os.path.join(folder, "out.csv"), os.path.join(folder, "out.json")
        rows = vault.export_csv(body["data"], csv_path)
        count = vault.export_json(body["data"], json_path)
        with open(csv_path, encoding="utf-8", newline="") as f:
            csv_text = f.read()
        with open(json_path, encoding="utf-8", newline="") as f:
            json_text = f.read()
        return {"csv": csv_text, "csv_rows": rows, "json": json_text, "json_rows": count}
    if name == "check_folder":
        os.environ["SECRETSPACE_DATA_DIR"] = os.path.join(body["home"], "data")
        on_phone = accounts.unlock(body["username"], body["password"])
        checks = {}
        for vault_id in on_phone.vault_ids():
            session = account_sync.AccountSync(on_phone, None, vault_id)
            try:
                session.prepare(session.file.load())
                checks[session.file.name] = not session.has_work()
            finally:
                session.close()
        return {"nothing_to_merge": checks}
    raise KeyError(name)


def gui_free(module):
    """
    The PC module itself; or, where it cannot be imported because this
    machine has no Tk (a container, WSL), its plain functions and constants
    read from the same source file -- the PC's own code, without its windows.
    """
    try:
        return __import__(module)
    except ImportError:
        import ast
        import types
        path = os.path.join(PC, module + ".py")
        with open(path, encoding="utf-8") as f:
            tree = ast.parse(f.read(), path)
        found = types.ModuleType(module + "_without_gui")
        found.__dict__.update(account_sync=account_sync, accounts=accounts, changelog=changelog)
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.Assign, ast.AnnAssign)):
                try:
                    exec(compile(ast.Module([node], []), path, "exec"), found.__dict__)
                except Exception:
                    pass                                        # a widget or a theme value
        return found


def start_control():
    """POST /<action> with a JSON body: one PC-side step, answered in JSON."""
    lock = threading.Lock()

    class Control(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            size = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(size) or b"{}")
            try:
                with lock:
                    reply, status = pc_action(self.path.strip("/"), body), 200
            except Exception as e:                      # the test shows it
                import traceback
                reply, status = {"error": f"{type(e).__name__}: {e}",
                                 "trace": traceback.format_exc()}, 500
            raw = json.dumps(reply, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    control = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Control)
    threading.Thread(target=control.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{control.server_address[1]}"


def main():
    shutil.rmtree(LAB, ignore_errors=True)
    os.makedirs(LAB)
    cert, key = certificate(LAB, "server")
    other, _ = certificate(LAB, "impostor")
    httpd, url = start_server(cert, key)
    SERVER.update(url=url, ca_file=cert, store=httpd.store.root)

    device("pc-alice")
    made = accounts.prepare_account("alice", PW)
    alice = made.save()
    assert account_sync.connect(alice, url, cert, TOKEN) == "created"
    add(alice, None, "Bänk", "p€ss \"q\"", notes="line1\nline2")
    add(alice, None, "Mail", "m41l", url="https://mail.example")
    team = alice.create_vault("Team").hex
    add(alice, team, "Router", "r0uter")
    sync_all(alice)

    device("pc-bob")
    bob = accounts.prepare_account("bob", "bob's password").save()
    assert account_sync.connect(bob, url, cert, TOKEN) == "created"
    sync_all(bob)
    shared = bob.create_vault("From Bob").hex
    add(bob, shared, "Printer", "pr1nt")
    sync_all(bob)
    with_server(bob, lambda s: account_sync.share_vault(
        bob, s, shared, account_sync.lookup_contact(bob, s, "alice"), accounts.ROLE_READER))

    # carol: the sync tests (SyncTest) -- her phone and her PC take turns,
    # and bob shares "Family" with her as an editor.
    device("pc-carol")
    made_carol = accounts.prepare_account("carol", CAROL_PW)
    carol = made_carol.save()
    assert account_sync.connect(carol, url, cert, TOKEN) == "created"
    for site, password in (("Bank", "bank-0"), ("Mail", "mail-0"), ("Shop", "shop-0")):
        add(carol, None, site, password)
    sync_all(carol)
    device("pc-bob")
    family = bob.create_vault("Family").hex
    add(bob, family, "Wi-Fi", "w1f1")
    sync_all(bob)
    with_server(bob, lambda s: account_sync.share_vault(
        bob, s, family, account_sync.lookup_contact(bob, s, "carol"), accounts.ROLE_EDITOR))
    device("pc-carol")
    sync_all(carol)
    PCS.update({"carol": carol, "bob": bob})

    # erin: the app's Sync with its questions (OpenAccountTest)
    device("pc-erin")
    made_erin = accounts.prepare_account("erin", "erin's pass")
    erin = made_erin.save()
    assert account_sync.connect(erin, url, cert, TOKEN) == "created"
    add(erin, None, "Bank", "bank-0")
    sync_all(erin)
    PCS["erin"] = erin

    # dave: the Vaults screen (VaultsTest) -- his phone and his PC make,
    # rename, delete and put back vaults; bob shares one he then leaves.
    device("pc-dave")
    made_dave = accounts.prepare_account("dave", "dave's pass")
    dave = made_dave.save()
    assert account_sync.connect(dave, url, cert, TOKEN) == "created"
    sync_all(dave)
    PCS["dave"] = dave

    # hank: the membership check after an unlock (MembershipAtUnlockTest) --
    # bob shares vaults with him, then removes him or deletes them.
    device("pc-hank")
    made_hank = accounts.prepare_account("hank", "hank's pass")
    hank = made_hank.save()
    assert account_sync.connect(hank, url, cert, TOKEN) == "created"
    sync_all(hank)

    # gus: password change, recovery and a new phrase (RecoveryTest)
    device("pc-gus")
    made_gus = accounts.prepare_account("gus", "gus's pass")
    gus = made_gus.save()
    assert account_sync.connect(gus, url, cert, TOKEN) == "created"
    add(gus, None, "Bike", "b1ke")
    sync_all(gus)

    # nora: the app's model (AppModelLabTests) -- her phone signs in, syncs
    # with questions, shares with bob, and bob shares with and removes her.
    device("pc-nora")
    made_nora = accounts.prepare_account("nora", "nora's pass")
    nora = made_nora.save()
    assert account_sync.connect(nora, url, cert, TOKEN) == "created"
    add(nora, None, "Bank", "bank-0")
    add(nora, None, "Mail", "mail-0")
    sync_all(nora)
    PCS["nora"] = nora

    # jill: the app's master password change and recovery from the server
    # (AppModelLabTests), apart from nora, whose password stays.
    device("pc-jill")
    made_jill = accounts.prepare_account("jill", "jill's pass")
    jill = made_jill.save()
    assert account_sync.connect(jill, url, cert, TOKEN) == "created"
    add(jill, None, "Shed", "sh3d")
    sync_all(jill)

    device("pc-alice")
    sync_all(alice)
    expected = {alice.vault_file(v).name: alice.vault_file(v).load() for v in alice.vault_ids()}
    assert set(expected) == {"Personal", "Team", "From Bob"}, expected.keys()

    phone_home = os.path.join(LAB, "phone")
    lab = {"url": url, "ca_file": cert, "impostor_ca_file": other, "username": "alice",
           "password": PW, "secret_key_text": made.secret_key_text, "phone_home": phone_home,
           "vaults": expected, "roles": {"Team": "owner", "From Bob": "reader"},
           "bob_fingerprint": bob.fingerprint,
           "phone_made": os.path.join(LAB, "phone-made.json"),
           "erin": {"username": "erin", "password": "erin's pass",
                    "secret_key_text": made_erin.secret_key_text},
           "gus": {"username": "gus", "password": "gus's pass", "secret_key_text": made_gus.secret_key_text,
                   "phrase": made_gus.recovery_phrase},
           "dave": {"username": "dave", "password": "dave's pass", "secret_key_text": made_dave.secret_key_text},
           "hank": {"username": "hank", "password": "hank's pass", "secret_key_text": made_hank.secret_key_text},
           "carol": {"username": "carol", "password": CAROL_PW, "secret_key_text": made_carol.secret_key_text},
           "nora": {"username": "nora", "password": "nora's pass", "secret_key_text": made_nora.secret_key_text},
           "jill": {"username": "jill", "password": "jill's pass", "secret_key_text": made_jill.secret_key_text,
                    "phrase": made_jill.recovery_phrase},
           "sign_up_code": TOKEN, "control": start_control(), **start_relay()}
    lab_file = os.path.join(LAB, "lab.json")
    with open(lab_file, "w", encoding="utf-8") as f:
        json.dump(lab, f, indent=1, ensure_ascii=False)
    print("lab server at", url, flush=True)

    command = list(COMMAND)
    if command and os.path.isfile(os.path.join(ROOT, command[0])):
        command[0] = os.path.join(ROOT, command[0])
    env = dict(os.environ, SECRETSPACE_LAB=lab_file, SECRETSPACE_SWAP=swap_server.start_control())
    code = subprocess.call(command, cwd=ROOT, env=env) if command else 0
    if code != 0:
        print("the command failed:", code)
        return code
    return check_phone(lab, alice)


def check_phone(lab, alice):
    """The phone's folder, opened by the PC's code."""
    checks = {}
    with open(lab["phone_made"], encoding="utf-8") as f:
        phone_made = json.load(f)

    with open(os.path.join(lab["phone_home"], "accounts", "alice", "account.json"), encoding="utf-8") as f:
        left = f.read()
    checks["the phone's account.json is sealed"] = "sealed" in json.loads(left) and json.loads(left)["format"] == 3
    checks["no vault or contact is named in the phone's account.json"] = not any(
        json.dumps(name) in left for name in ["bob", phone_made["name"], *lab["vaults"]])
    os.environ["SECRETSPACE_DATA_DIR"] = os.path.join(lab["phone_home"], "data")
    on_phone = accounts.unlock("alice", PW)          # the Secret Key as the phone stored it
    names = {on_phone.vault_file(v).name: v for v in on_phone.vault_ids()}
    checks["the PC opens the phone's account with the password only"] = True
    checks["the same vaults, and the phone's own"] = set(names) == set(lab["vaults"]) | {phone_made["name"]}
    for name, data in lab["vaults"].items():
        checks[f"“{name}” holds the same"] = on_phone.vault_file(names[name]).load() == data
    checks["“From Bob” is a reader's"] = on_phone.vault_role(names["From Bob"]) == "reader"
    bob = on_phone.contact("bob")
    checks["bob's keys remembered, not marked as checked"] = bob is not None and not bob["verified"]
    for name in lab["vaults"]:
        session = account_sync.AccountSync(on_phone, None, names[name])
        try:
            local = session.file.load()
            session.prepare(local)
            checks[f"“{name}”: nothing to merge (the phone's base is right)"] = not session.has_work()
        finally:
            session.close()

    device("pc-alice")
    changes = sync_all(alice)
    got = {alice.vault_file(v).name: alice.vault_file(v).load() for v in alice.vault_ids()}
    checks["alice's PC gets the vault made on the phone"] = phone_made["name"] in changes.added
    checks["with what the phone put in it"] = \
        got.get(phone_made["name"], {}).get("accounts") == phone_made["data"]["accounts"]

    for name, ok in checks.items():
        print(("PASS " if ok else "FAIL ") + name)
    print(f"{sum(checks.values())}/{len(checks)} passed")
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
