"""
A TLS server that breaks connections and changes its certificate.

A signed login must go over the connection it was signed for, or nowhere
(Sources/SecretSpaceCore/SignedConnection.swift). This server tries to make it
go elsewhere: its connections end at every point of a request, and the next
one shows another certificate, which the app was told to trust as well.
LoginConnectionTests asks it what arrived where.

1. For the tests, on its own (tools/lab_server.py starts one too):

       python3 tools/swap_server.py -- swift test --filter LoginConnectionTests

   It needs Python with `cryptography`, and nothing else.

2. With a real iPhone, whose TLS no other machine can stand in for:

       py -3 tools/swap_server.py --phone 192.168.1.20

   (this computer's own address). It writes the certificates to give to the
   phone, says what to type there, and says PASS or FAIL for each step.
   Nothing real is typed or sent: the account does not exist.
"""

import base64
import datetime
import hashlib
import http.server
import ipaddress
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading

NONCE = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY="
#: Where a connection ends, once its ``answers`` requests are answered.
STAYS, CLOSED, RESET, AFTER_HEAD, AFTER_BODY = "stays", "closed", "reset", "after head", "after body"


def certificate(folder, name, hosts=("127.0.0.1",)):
    """A self-signed certificate for ``hosts``, as SecretSpace Server makes its own: (certificate, key)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SecretSpace sync server")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address(h)) for h in hosts] + [x509.DNSName("localhost")]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .sign(key, hashes.SHA256()))
    cert_path = os.path.join(folder, name + ".crt")
    key_path = os.path.join(folder, name + ".key")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return cert_path, key_path


class Certificates:
    """0 and 1, which the app trusts (``trusted``: both in one file), and 2, which it was never given."""

    def __init__(self, folder, hosts=("127.0.0.1",)):
        self.contexts, self.shown = [], []
        self.trusted = os.path.join(folder, "secretspace-check.crt")
        for n in range(3):
            cert, key = certificate(folder, f"swap-{n}", hosts)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            self.contexts.append(context)
            with open(cert, encoding="ascii") as f:
                pem = f.read()
            self.shown.append(hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest())
            if n < 2:
                with open(self.trusted, "a", encoding="ascii") as f:
                    f.write(pem)


def answer_all(method, path, body):
    """The same to everything: a one-time number and a session."""
    return 200, {"nonce": NONCE, "session": "s"}


class Swapping:
    """Each connection as ``plan`` says -- (certificate, answers, end) -- the last one for all that follow."""

    def __init__(self, certificates, plan, answer=answer_all, host="127.0.0.1", port=0):
        self.certificates, self.plan, self.answer = certificates, plan, answer
        self.got = []           # {certificate, resumed, line, body} for every request, as it arrived
        self.failed = 0         # connections the app ended at the handshake
        self.connections = 0
        self._open, self._lock = [], threading.Lock()
        self._listening = socket.create_server((host, port))
        self.port = self._listening.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                raw, _ = self._listening.accept()
            except OSError:
                return
            with self._lock:
                step = self.plan[min(self.connections, len(self.plan) - 1)]
                self.connections += 1
                self._open.append(raw)
            threading.Thread(target=self._serve, args=(raw, *step), daemon=True).start()

    @staticmethod
    def _head(tls):
        text = b""
        while not text.endswith(b"\r\n\r\n"):
            byte = tls.recv(1)
            if not byte:
                return None
            text += byte
        return text.decode("latin-1").strip().split("\r\n")

    @staticmethod
    def _reset(tls):
        tls.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii" if os.name != "nt" else "hh", 1, 0))
        socket.socket.close(tls)

    def _serve(self, raw, n, answers, end):
        raw.settimeout(60)
        try:
            tls = self.certificates.contexts[n].wrap_socket(raw, server_side=True)
        except OSError:
            self.failed += 1
            return raw.close()
        try:
            self._talk(tls, n, answers, end)
        except OSError:
            tls.close()

    def _talk(self, tls, n, answers, end):
        with self._lock:
            self._open.append(tls)
        answered = 0
        while True:
            last = answers is not None and answered >= answers
            if last and end == CLOSED:
                return tls.close()
            if last and end == RESET:
                return self._reset(tls)
            head = self._head(tls)
            if head is None:
                return tls.close()
            seen = {"certificate": n, "resumed": bool(tls.session_reused), "line": head[0], "body": None}
            if last and end == AFTER_HEAD:
                self.got.append(seen)
                return self._reset(tls)
            headers = dict(h.lower().split(":", 1) for h in head[1:])
            size, body = int(headers.get("content-length", "0")), b""
            while len(body) < size:
                more = tls.recv(size - len(body))
                if not more:
                    return tls.close()
                body += more
            seen["body"] = body.decode("utf-8") if body else None
            self.got.append(seen)
            if last and end == AFTER_BODY:
                return tls.close()
            method, path = head[0].split(" ")[:2]
            status, reply = self.answer(method, path, body)
            raw = json.dumps(reply).encode()
            tls.sendall(b"HTTP/1.1 %d X\r\nContent-Length: %d\r\n\r\n" % (status, len(raw)) + raw)
            answered += 1

    def signed(self):
        """What came of requests that carry a signature."""
        return [g for g in self.got if g["line"].split(" ")[1] in ("/v2/login", "/v2/me/login-key", "/v2/me/keyset",
                                                                   "/v2/recovery")]

    def stop(self):
        # shutdown wakes the thread in accept(), which close alone does not everywhere
        for s in [self._listening] + self._open:
            for step in (lambda: s.shutdown(socket.SHUT_RDWR), s.close):
                try:
                    step()
                except OSError:
                    pass


# ---------------------------------------------------------------------------
# A real iPhone, step by step
# ---------------------------------------------------------------------------
class PhoneCheck:
    """
    A server that is no SecretSpace server but looks like one up to the
    login, which it always refuses. Every connection shows another certificate
    than the one before and carries one answer, so what the app saw at its
    last connection is never what it sees at the next.
    """
    NAME, PASSWORD = "check", "check"
    #: (what happens to the login's own connection, what the app says then)
    STEPS = [
        ("it is answered", "Wrong username, master password or Secret Key"),
        ("it breaks off after the head of the request", "Your server can't be reached"),
        ("it breaks off after the login was sent", "Your server can't be reached"),
        ("it shows a certificate the phone does not know", "The server's certificate was rejected"),
    ]

    def __init__(self, folder, host="127.0.0.1", listen=None):
        self.certificates = Certificates(folder, sorted({host, "127.0.0.1"}))
        self.step, self._next = 0, 0
        self.server = Swapping(self.certificates, self, self._answer, listen or host)
        self.url = f"https://{host}:{self.server.port}"
        self.logins = 0

    # The plan: asked for connection after connection, it never ends.
    def __len__(self):
        return 1 << 30

    def __getitem__(self, n):
        self._next = 1 - self._next
        if self._after_challenge():
            if self.step == 1:
                return self._next, 0, AFTER_HEAD
            if self.step == 2:
                return self._next, 0, AFTER_BODY
            if self.step == 3:
                return 2, 1, CLOSED
        return self._next, 1, CLOSED

    def _after_challenge(self):
        return bool(self.server.got) and "/v2/challenge" in self.server.got[-1]["line"]

    def _answer(self, method, path, body):
        if path == "/health":
            return 200, {"status": "ok", "version": "6.0.0", "api": [1, 2], "min_client": {},
                         "features": ["vaults", "sharing", "recovery", "signed-keys", "format-2", "pq1", "pq2",
                                      "pq-only", "login-sig"]}
        if path.startswith("/v2/prelogin/"):
            return 200, {"username": self.NAME, "kdf": {"salt": base64.b64encode(b"0123456789abcdef").decode(),
                                                        "passes": 3, "memory_kib": 65536, "lanes": 1}}
        if path == "/v2/challenge":
            return 200, {"nonce": NONCE}
        return 401, {"error": "Wrong username or Login Key."}

    def verdict(self):
        """What is wrong with this step, "" when nothing; None while the app has not come that far."""
        got = self.server.signed()
        for g in got:
            if g["resumed"]:
                return "the login's connection was resumed: the app was not shown its certificate"
            if g["body"] and json.loads(g["body"])["certificate"] != self.certificates.shown[g["certificate"]]:
                return "a login arrived over a connection it was not signed for"
        if self.step == 3:
            asked = sum("/v2/challenge" in g["line"] for g in self.server.got)
            if got:
                return "a login was sent to a certificate the phone does not know"
            return "" if asked and self.server.failed else None
        # Answered: once more by itself, with the Login Key of the old format. Broken off: never again.
        if len(got) > (2 if self.step == 0 else 1):
            return "the login was sent again after its connection broke off"
        return "" if len(got) == (2 if self.step == 0 else 1) else None

    def next(self):
        self.step += 1
        self.server.got.clear()
        self.server.failed = 0


def secret_key():
    """A Secret Key as the test data has one: it belongs to nobody."""
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "..", "Tests", "SecretSpaceCoreTests", "vectors.json"), encoding="utf-8") as f:
        return json.load(f)["secret_key_spellings"][0]["text"]


def phone(host):
    import time
    folder = tempfile.mkdtemp(prefix="secretspace-check-")
    check = PhoneCheck(folder, host, "0.0.0.0")
    print(f"""
1. Give the phone this file, as you did with your server's certificate:
     {check.certificates.trusted}
2. On the phone: Sign in from a server, with
     Server address    {check.url}
     Certificate       the file from 1
     Username          {check.NAME}
     Master password   {check.PASSWORD}
     Secret Key        {secret_key()}
3. Press Sign in once for each step below. The sign-in never works: that is right.
""")
    bad = 0
    for number, (what, says) in enumerate(PhoneCheck.STEPS, 1):
        print(f"Step {number}: the login's connection: {what}. Press Sign in ...", flush=True)
        while (wrong := check.verdict()) is None:
            time.sleep(0.2)
        time.sleep(4)                               # would it be sent again?
        wrong = check.verdict() or wrong
        print(f"  FAIL: {wrong}" if wrong else f"  PASS. The phone says: {says} ...", flush=True)
        bad += bool(wrong)
        check.next()
    check.server.stop()
    print("\nFAIL" if bad else "\nPASS: the login only ever went where it was signed for.")
    return 1 if bad else 0


# ---------------------------------------------------------------------------
# For the tests: started and asked over plain HTTP on this machine
# ---------------------------------------------------------------------------
def start_control():
    folder = tempfile.mkdtemp(prefix="secretspace-swap-")
    certificates, running = Certificates(folder), {}

    def act(name, body):
        if name == "info":
            return {"trusted": certificates.trusted, "shown": certificates.shown}
        if name == "start":                         # {plan: [[certificate, answers or null, end], ...]}
            server = Swapping(certificates, [tuple(p) for p in body["plan"]])
            running[str(server.port)] = server
            return {"id": str(server.port), "url": f"https://127.0.0.1:{server.port}"}
        if name == "phone":                         # the check of a real iPhone, with the test as the phone
            check = PhoneCheck(tempfile.mkdtemp(dir=folder))
            running["phone"] = check
            return {"url": check.url, "trusted": check.certificates.trusted, "username": check.NAME,
                    "password": check.PASSWORD, "secret_key_text": secret_key(), "steps": [s[1] for s in check.STEPS]}
        if name == "phone_step":
            wrong = running["phone"].verdict()
            running["phone"].next()
            return {"wrong": "nothing came" if wrong is None else wrong}
        if name == "got":                           # {id}: every request that arrived
            return {"got": running[body["id"]].got, "failed": running[body["id"]].failed}
        if name == "stop":                          # {id}
            running.pop(body["id"]).stop()
            return {}
        raise KeyError(name)

    class Control(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            size = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(size) or b"{}")
            try:
                status, reply = 200, act(self.path.strip("/"), body)
            except Exception as e:                  # noqa: BLE001 -- told to the test
                status, reply = 500, {"error": f"{type(e).__name__}: {e}"}
            raw = json.dumps(reply).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args):
            pass

    control = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Control)
    threading.Thread(target=control.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{control.server_address[1]}"


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--phone":
        sys.exit(phone(sys.argv[2]))
    if len(sys.argv) < 3 or sys.argv[1] != "--":
        sys.exit(__doc__)
    sys.exit(subprocess.call(sys.argv[2:], env=dict(os.environ, SECRETSPACE_SWAP=start_control())))
