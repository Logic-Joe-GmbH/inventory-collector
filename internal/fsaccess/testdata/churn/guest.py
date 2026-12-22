"""Run only in the throwaway Ubuntu guest with its own daemon and tmpfs."""
import os
from pathlib import Path
import select
import subprocess as sp
import tarfile
import time


def run(*args):
    return sp.check_output(args, text=True, timeout=60).strip()


def docker(*args):
    return run("docker", *args)


def spawn(image):
    return docker("run", "-d", "--network", "none", image, "/usr/bin/sleep", "1800")


def pid(cid):
    return docker("inspect", "--format", "{{.State.Pid}}", cid)


def fixture():
    # Build the image solely from fixture data and the guest's own executable.
    with tarfile.open("/run/root.tar", "w", dereference=True) as archive:
        archive.add("/usr/bin/sleep", "usr/bin/sleep")
        for part in run("ldd", "/usr/bin/sleep").split():
            if part.startswith("/"):
                archive.add(part, part[1:])
        for name, value in [("etc/os-release", "ID=fixture\n"), ("marker", "verified\n")]:
            Path("/run/content").write_text(value)
            archive.add("/run/content", name)
    docker("import", "/run/root.tar", "fixture:base")
    blog = Path("/var/www/blog")
    blog.mkdir(parents=True, exist_ok=True)
    (blog / "composer.lock").write_text('{"packages":[],"packages-dev":[]}')
    ns = Path("/run/snapd/ns")
    ns.mkdir(parents=True, exist_ok=True)
    (ns / "demo.mnt").touch()
    # A namespace cannot pin itself. Mount a separate child namespace
    # beneath a non-shared mount, as required for persistent namespaces.
    run("mount", "--bind", str(ns), str(ns))
    run("mount", "--make-private", str(ns))
    run("unshare", "--mount=" + str(ns / "demo.mnt"), "true")
    Path("/run/source").touch()
    Path("/run/target").touch()
    run("mount", "--bind", "/run/source", "/run/target")
    Path("/run/source").unlink()
    Path("/run/context").mkdir()
    Path("/run/context/Dockerfile").write_text("FROM fixture:base\nCOPY revision /revision\n")


def poll_cost():
    # Separate measurement, no cache or polling inside the collector.
    Path("/run/sample").mkdir()
    with open("/proc/1/mountinfo", "rb") as table:
        table.read()
        watch = select.poll()
        watch.register(table.fileno(), select.POLLPRI)
        start = time.monotonic_ns()
        fired = sum(bool(watch.poll(0)) for _ in range(10000))
        elapsed = time.monotonic_ns() - start
        run("mount", "--bind", "/run/context", "/run/sample")
        added = watch.poll(0)
        run("umount", "/run/sample")
        removed = watch.poll(0)
        print("POLL ns_per_check", elapsed // 10000, "idle_events", fired,
              "bind", added, "unmount", removed, flush=True)


def measure(case, index, motion):
    procs = [pid(c) for c in steady]
    if motion and case in ("restart", "build"):
        procs.append(pid(mobile[0]))
    proc = sp.Popen(["unshare", "--mount", "--propagation", "private", "/probe",
                     "-test.run=^TestGuestChurn$", "-test.v"],
                    env=dict(os.environ, FIXTURE_PIDS=",".join(procs)),
                    text=True, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.STDOUT)
    start = time.monotonic()
    pinned = False
    for line in proc.stdout:
        if line.strip() == "PINNED":
            pinned = True
            break
        if not line.startswith("=== RUN"):
            print(line.strip())
    if pinned:
        proc.stdin.write("start\n")
        proc.stdin.flush()
    if motion and pinned:
        if case == "ten":
            for _ in range(10):
                docker("run", "--rm", "--network", "none", "fixture:base", "/usr/bin/sleep", "0.35")
        elif case == "restart":
            for _ in range(2):
                at = time.monotonic()
                docker("restart", "-t", "0", mobile[0])
                time.sleep(max(0, 1 + at - time.monotonic()))
        elif case == "build":
            Path("/run/context/revision").write_text(str(index))
            docker("build", "--network", "none", "-q", "-t", "fixture:next", "/run/context")
            old = mobile[0]
            mobile[0] = spawn("fixture:next")
            docker("container", "rm", "-f", old)
        else:
            time.sleep(.25)
    output, _ = proc.communicate("done\n" if pinned else None, timeout=60)
    print(case, index, "elapsed_ms", round((time.monotonic()-start)*1000), "exit", proc.returncode,
          [x for x in output.splitlines() if not x.startswith(("--- PASS", "PASS"))][:6], flush=True)
    return pinned and proc.returncode == 0 and "GUEST host=read stable=2" in output


run("mount", "--make-rprivate", "/")
run("mount", "--make-rshared", "/")
print("Engine", docker("version", "--format", "{{.Server.Version}}"), docker("info", "--format", "{{.Driver}}"))
fixture()
poll_cost()
steady = [spawn("fixture:base"), spawn("fixture:base")]
mobile = [spawn("fixture:base")]
rows = [line.split() for line in Path("/proc/1/mountinfo").read_text().splitlines()]
net = sum(r[3].startswith("net:[") for r in rows)
mnt = sum(r[3].startswith("mnt:[") for r in rows)
deleted = sum("deleted" in r[3] for r in rows)
print("GUEST_TABLE rows", len(rows), "net", net, "mnt", mnt, "deleted", deleted, flush=True)
assert net and mnt and deleted
failed = 0
for case in ("quiet", "ten", "restart", "build"):
    passed = retries = 0
    for index in range(8):
        if measure(case, index, True):
            passed += 1
        else:
            retries += int(measure(case, index, False))
    print("CASE", case, "read", passed, "of 8", "recovered", retries, flush=True)
    failed += 8-passed
assert not failed
