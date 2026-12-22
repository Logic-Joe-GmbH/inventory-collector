"""Only in a fresh, networkless test guest. Never print Ansible's captured output."""
import base64
import hashlib
import http.server
import json
import os
from pathlib import Path
import pwd
import secrets
import ssl
import stat
import subprocess
import sys
import tempfile
import threading


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def key():
    return "smk_" + secrets.token_hex(8) + "_" + secrets.token_urlsafe(32)


def quiet(*args):
    require(subprocess.run(args, capture_output=True).returncode == 0, "failed: " + args[0])


def token_state():
    if not os.path.lexists(token):
        return None
    info = token.lstat()
    data = token.read_bytes() if stat.S_ISREG(info.st_mode) else os.readlink(token).encode()
    return info.st_ino, info.st_uid, info.st_gid, info.st_mode, info.st_nlink, digest(data)


def installer():
    # The existing signed guest delivery stops at step 10, after storing the
    # credential but before starting services. The curl double checks the body.
    setup = key()
    body = json.dumps({"key": setup, "label": "guest"}, separators=(",", ":")).encode()
    Path("/run/enroll.sha256").write_text(digest(body) + "  -\n")
    Path("/run/stop").write_text("10\n")
    result = subprocess.run(
        ["sh", "install.sh", "--platform", "https://localhost", "--allowed-signers",
         "/opt/allowed", "--sums-sha256", digest(Path("SHA256SUMS").read_bytes()),
         "--host-label", "guest", "--key-stdin", "--collect", ""],
        input=(setup + "\n").encode(), capture_output=True, timeout=120)
    output = result.stdout + result.stderr
    expected = Path("/opt/token").read_bytes()
    require(setup.encode() not in output and expected.strip() not in output, "installer leaked data")
    require(result.returncode == 88 and Path("/run/enrolled").is_dir(), "missing enrollment")
    info = token.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
            stat.S_IMODE(info.st_mode) == 0o600 and info.st_uid == uid and
            token.read_bytes() == expected, "wrong local credential")
    print("PASS installer key-stdin, one synthetic enrollment, credential stored before step 10")


def exercise(work, smoke):
    # Use a private trust anchor only in the Ansible process and its local modules.
    cert = work / "localhost.crt"
    tls_key = work / "localhost.key"
    quiet("openssl", "req", "-newkey", "ed25519", "-x509", "-nodes", "-days", "1",
          "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
          "-out", cert, "-keyout", tls_key)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, tls_key)
    signing = work / "signing"
    quiet("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", signing)
    algo, public, *_ = signing.with_suffix(".pub").read_text().split()
    principal = 'collector-release namespaces="secmon-collector-release" '
    signer = principal + algo + " " + public
    receipt = work / "receipt"
    # Record one pair of digests per invocation, never raw arguments or input.
    stub = f"""#!/bin/sh
exec python3 -c '
import hashlib, json, sys
with open("{receipt}", "a") as out:
    print(hashlib.sha256(json.dumps(sys.argv[1:]).encode()).hexdigest(),
          hashlib.sha256(sys.stdin.buffer.read()).hexdigest(), file=out)
' "$@"
""".encode()
    sums = (digest(stub) + "  install.sh\n").encode()
    manifest = work / "SHA256SUMS"
    manifest.write_bytes(sums)
    quiet("ssh-keygen", "-q", "-Y", "sign", "-f", signing, "-n", "secmon-collector-release", manifest)
    files = {"SHA256SUMS": sums, "install.sh": stub,
             "SHA256SUMS.sig": manifest.with_suffix(".sig").read_bytes()}
    requests = []

    class Local(http.server.BaseHTTPRequestHandler):
        def parse_request(self):
            if not super().parse_request():
                return False
            requests.append(self.path)
            return True

        def do_GET(self):
            name = self.path.removeprefix("/collector/0.6.0/")
            if name not in files:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(files[name])))
            self.end_headers()
            self.wfile.write(files[name])

        def log_message(self, *args):
            pass

    env = dict(os.environ, SSL_CERT_FILE=str(cert), ANSIBLE_NOCOLOR="1",
               ANSIBLE_PIPELINING="1", ANSIBLE_ROLES_PATH="/opt/roles",
               ANSIBLE_LOCAL_TEMP=str(work / "local"), ANSIBLE_REMOTE_TEMP=str(work / "remote"),
               NO_PROXY="localhost,127.0.0.1", no_proxy="localhost,127.0.0.1")
    if smoke:
        manager = work / "systemctl"
        manager.write_text('#!/bin/sh\n[ "$*" = "show --property=Version --value" ] || exit 1\necho 255\n')
        manager.chmod(0o700)
        env["PATH"] = str(work) + ":" + env["PATH"]

    credential = ("smi_" + secrets.token_hex(8) + "_" + secrets.token_urlsafe(32)).encode()
    play = work / "play.json"

    def check(name, *, update=False, keep_key=False, failure=None, allowed=signer):
        requests.clear()
        receipt.write_bytes(b"")
        before = token_state()
        checksum = digest(files["SHA256SUMS"])
        values = dict(secmon_platform_url=platform, secmon_collector_version="0.6.0",
                      secmon_sums_sha256=checksum, secmon_allowed_signers=allowed)
        run_env = env.copy()
        run_env.pop("HANDOFF_KEY", None)
        secret = key()
        if not update or keep_key:
            values["secmon_setup_key"] = "{{ lookup('ansible.builtin.env', 'HANDOFF_KEY') }}"
            run_env["HANDOFF_KEY"] = secret
        play.write_text(json.dumps([dict(hosts="localhost", connection="local", gather_facts=False,
                                         roles=["inventory_collector"], vars=values)]))
        result = subprocess.run(["ansible-playbook", "-vvv", "-i", "localhost,", str(play)],
                                env=run_env, capture_output=True, timeout=90)
        output = result.stdout + result.stderr
        require(secret.encode() not in output and credential not in output, name + ": leaked data")
        require(before == token_state(), name + ": credential changed")
        expected = [] if failure == "unsafe" else sorted("/collector/0.6.0/" + k for k in files)
        require(sorted(requests) == expected, name + ": unexpected downloads")
        if failure:
            marker = ("Unsichere oder unvollständige Angaben zur Kennungsdatei" if failure == "unsafe"
                      else "Signatur von SHA256SUMS prüfen")
            require(result.returncode == 2 and marker.encode() in output and not receipt.read_bytes(),
                    name + ": wrong refusal")
            if failure == "signature":
                require(b"ssh-keygen -Y verify" in output and b"SHA256SUMS ist die Liste" not in output,
                        name + ": wrong verification step")
        else:
            args = ["--platform", platform, "--sums-sha256", checksum, "--yes"]
            if not update:
                args.append("--key-stdin")
            args += ["--allowed-signers", "allowed_signers"]
            data = b"" if update else (secret + "\n").encode()
            expected = digest(json.dumps(args).encode()) + " " + digest(data) + "\n"
            require(result.returncode == 0, name + ": role failed")
            require(receipt.read_text() == expected, name + ": wrong invocation or stdin")
        print("PASS role", name, flush=True)

    def regular(data=b"", owner=uid, mode=0o600):
        with token.open("xb") as out:
            out.write(data)
        os.chown(token, owner, -1)
        token.chmod(mode)

    with http.server.HTTPServer(("127.0.0.1", 0), Local) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        platform = f"https://localhost:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            check("missing")
            regular()
            check("empty")
            token.unlink()
            regular(credential + b"\n")
            check("update", update=True)
            check("update with key", update=True, keep_key=True)
            token.unlink()
            # /run is a different filesystem in the systemd guest.
            other = token.with_name("handoff-other")
            token.symlink_to(other)
            check("dangling link", failure="unsafe")
            other.touch(mode=0o600, exist_ok=False)
            os.chown(other, uid, -1)
            check("symlink", failure="unsafe")
            token.unlink()
            token.hardlink_to(other)
            check("hard link", failure="unsafe")
            token.unlink()
            other.unlink()
            regular(owner=0)
            check("owner", failure="unsafe")
            token.unlink()
            regular(mode=0o640)
            check("mode", failure="unsafe")
            token.unlink()
            # A syntactically valid hardware public key must reach verification.
            # It is not the signer. No authenticator is required.
            sk = "sk-ssh-ed25519@openssh.com"
            def field(data):
                return len(data).to_bytes(4, "big") + data
            blob = field(sk.encode()) + field(base64.b64decode(public)[-32:]) + field(b"ssh:")
            check("hardware key format", failure="signature",
                  allowed=principal + sk + " " + base64.b64encode(blob).decode())
            # The pinned digest follows the changed list. Only the signature is stale.
            files["SHA256SUMS"] = sums + b"\n"
            check("stale signature", failure="signature")
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    require(Path("/.dockerenv").exists() and os.geteuid() == 0 and
            os.listdir("/sys/class/net") == ["lo"], "isolated test guest required")
    os.umask(0o077)
    token = Path("/etc/inventory-collector/token")
    require(not token.parent.is_symlink() and not os.path.lexists(token), "guest must be empty")
    smoke = sys.argv[1:] == ["role"]
    if smoke:
        token.parent.mkdir()
        quiet("useradd", "--system", "--no-create-home", "inventory-collector")
    else:
        require(sys.argv[1:] == ["installer"], "unknown guest mode")
    uid = pwd.getpwnam("inventory-collector").pw_uid
    with tempfile.TemporaryDirectory(dir="/run") as tmp:
        exercise(Path(tmp), smoke)
    if not smoke:
        installer()
