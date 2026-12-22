"""Exercise the actual role and rendered cloud-init command inside the test machine."""
import hashlib
import http.server
import json
from pathlib import Path
import ssl
import subprocess
import threading

import yaml

assert Path("/.dockerenv").exists()
config = Path("/etc/inventory-collector/config.json")
signer = Path("/opt/allowed").read_text().strip()
checksum = hashlib.sha256(Path("SHA256SUMS").read_bytes()).hexdigest()
version = "0.6.0"

def run(*cmd):
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)

class Directory(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path):
        name = path.removeprefix("/collector/0.6.0/")
        assert name in ("SHA256SUMS", "SHA256SUMS.sig", "install.sh")
        return str(Path.cwd() / name)

    def log_message(self, *args):
        pass

cert = "/usr/local/share/ca-certificates/local.crt"
run("openssl", "req", "-newkey", "ed25519", "-x509", "-nodes", "-days", "1",
    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-out", cert, "-keyout", "/run/server.key")
run("update-ca-certificates")
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, "/run/server.key")
server = http.server.HTTPServer(("127.0.0.1", 0), Directory)
server.socket = context.wrap_socket(server.socket, server_side=True)
threading.Thread(target=server.serve_forever, daemon=True).start()
platform = f"https://localhost:{server.server_port}"
values = dict(secmon_platform_url=platform, secmon_collector_version=version, secmon_sums_sha256=checksum,
              secmon_allowed_signers=signer, secmon_collect=["cms", "tools"], secmon_no_names=False)
play = dict(hosts="localhost", connection="local", gather_facts=False, roles=["inventory_collector"], vars=values)
Path("/opt/play.json").write_text(json.dumps([play]))
run("systemctl", "reset-failed")
run("ansible-playbook", "/opt/play.json")
after = json.loads(config.read_bytes())
assert after["collect"] == ["cms", "tools"] and not after["no_names"]
cmd, = yaml.safe_load(Path("/opt/example.yaml").read_text())["runcmd"]
cmd = cmd.replace("https://ingest.example.com", platform).replace("0"*64, checksum)
cmd = cmd.replace("smk_…", "smk_"+"0"*16+"_"+"0"*43).replace('collector-release namespaces="secmon-collector-release" ssh-ed25519 AAAA…', signer)
Path("/run/cloud.sh").write_text(cmd)
run("systemctl", "reset-failed")
run("sh", "/run/cloud.sh")
after = json.loads(config.read_bytes())
assert len(after["collect"]) == 9 and after["no_names"]
# Feed independent manager values to the two wrappers. The installer
# and check A still see the real guest manager.
for manager, expected in [("248-1", False), ("252-bad", False), ("252-79.el9_9.1.alma.1", True)]:
    sample = cmd.replace("$(systemctl show --property=Version --value 2>/dev/null)", manager)
    sample = sample.replace("work=$(mktemp", "exit 0\nwork=$(mktemp")
    Path("/run/manager.sh").write_text(sample)
    result = subprocess.run(["sh", "/run/manager.sh"], capture_output=True)
    assert (result.returncode == 0) == expected
    tasks = yaml.safe_load(Path("/opt/roles/inventory_collector/tasks/main.yml").read_text())
    probe = dict(hosts="localhost", connection="local", gather_facts=False, tasks=[tasks[2]],
                 vars={**values, "secmon_manager": {"rc": 0, "stdout": manager + "\n"}})
    Path("/opt/probe.json").write_text(json.dumps([probe]))
    result = subprocess.run(["ansible-playbook", "/opt/probe.json"], capture_output=True)
    assert (result.returncode == 0) == expected

# The only sender here writes a synthetic result to the guest journal.
# The second failure must not pick up the first invocation's 401.
override = Path("/etc/systemd/system/inventory-collector.service.d/test.conf")
override.write_text("""[Service]
TemporaryFileSystem=
StandardError=journal
PrivateNetwork=yes
ExecStart=
ExecStart=/bin/sh -c 'cat /opt/synthetic-result >&2; exit 1'
""")
for status, reason in [(401, "unauthorized"), (503, "retry"), (403, "unauthorized")]:
    Path("/opt/synthetic-result").write_text(
        json.dumps({"target": "PRIVATE-BAIT", "status": status, "result": reason}, separators=(",", ":")) + "\n")
    Path("/opt/synthetic-result").chmod(0o644)
    run("systemctl", "reset-failed")
    failure = subprocess.run(["ansible-playbook", "/opt/play.json"], capture_output=True, text=True)
    output = failure.stdout + failure.stderr
    assert failure.returncode != 0
    assert "PRIVATE-BAIT" not in output and Path("/opt/token").read_text().strip() not in output
    journal = subprocess.run(["journalctl", "-b", "--no-pager", "-o", "cat",
                              "_SYSTEMD_UNIT=inventory-collector.service"], check=True, capture_output=True)
    observed = Path("/opt/synthetic-result").read_bytes() in journal.stdout
    print("synthetic", status, "journal match", observed, "generic failure", "Einrichtung fehlgeschlagen" in output)
    assert observed
    assert ("Kennung des Servers gilt nicht mehr" in output) == (status in (401, 403))
    assert ("Einrichtung fehlgeschlagen" in output) == (status == 503)
override.unlink()
run("systemctl", "daemon-reload")
local = Path("/etc/systemd/system/inventory-collector-discover.service.d/local.conf")
local.parent.mkdir(exist_ok=True)
local.write_text("[Service]\n# local\n")
run("systemctl", "reset-failed")
failure = subprocess.run(["ansible-playbook", "/opt/play.json"], capture_output=True, text=True)
assert failure.returncode != 0 and "Startprüfung A fehlgeschlagen" in failure.stdout
assert "Kennung des Servers gilt nicht mehr" not in failure.stdout
assert config.with_name("discovery-migration.pending").exists()
assert local.read_text() == "[Service]\n# local\n"
local.unlink()
local.parent.rmdir()
print("PASS manager suffix, current 401/403, stale 401, no credential output, blocked A")
server.shutdown()
