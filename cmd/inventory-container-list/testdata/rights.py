"""Run in the diagnostic unit of the disposable test machine only."""
import os
import socket

assert os.path.exists("/.dockerenv")
with open("/host-ipc") as host:
    assert host.read().strip() != os.readlink("/proc/self/ns/ipc")
print("private IPC, groups", os.getgroups(), flush=True)
assert sorted(os.listdir("/run")) == ["docker.sock", "systemd"]
assert os.listdir("/run/systemd") == ["incoming"]
# systemd mounts its own inaccessible incoming directory here.
# The fixture checks the original directory before and after the unit.
assert not os.access("/run/systemd/incoming", os.R_OK | os.X_OK)

# Snapshot taken outside the unit, including abstract UNIX sockets. Connect
# using the recorded socket type. No request is sent on any connection.
addresses = set()
with open("/host-sockets", "rb") as table:
    for row in table:
        cols = row.rstrip(b"\n").split(None, 7)
        if len(cols) == 8 and cols[7].startswith((b"/", b"@")):
            addresses.add((int(cols[4], 16), cols[7]))
assert any(name.endswith(b"/run/dbus/system_bus_socket") for _, name in addresses)
addresses.add((socket.SOCK_STREAM, b"/run/docker.sock"))
connected = set()
for kind, name in addresses:
    address = b"\0" + name[1:] if name.startswith(b"@") else name
    with socket.socket(socket.AF_UNIX, kind) as client:
        client.settimeout(1)
        if client.connect_ex(address) == 0:
            connected.add(os.path.realpath(name) if name.startswith(b"/") else name)
print("host sockets checked", len(addresses), "connected", connected, flush=True)
assert connected == {b"/run/docker.sock"}

denied = ["/", "/tmp", "/var/tmp", "/dev/shm", "/run", "/var/lib", "/usr/local/bin"]
for directory in denied:
    try:
        with open(os.path.join(directory, "c5a-write"), "xb"):
            raise AssertionError(directory)
    except OSError:
        pass
with open("/var/lib/inventory-collector-containers/c5a-write", "xb"):
    pass
print("write denied", denied, "state writable", flush=True)
