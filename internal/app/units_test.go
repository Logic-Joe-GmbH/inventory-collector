package app

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const unitDir = "../../deploy/systemd/"

func unitData(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(unitDir + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
func TestDiscoveryUnitContract(t *testing.T) {
	unit := unitData(t, "inventory-collector-discover.service")
	_, body, ok := strings.Cut(unit, "[Service]\n")
	if !ok {
		t.Fatal("missing service")
	}
	body = "[Service]\n" + body
	// Pin the entire approved service section, including comments and the final newline.
	if fmt.Sprintf("%x", sha256.Sum256([]byte(body))) != "77e8a833a990341ac7bab8012402e05ecd1d3ddbca629f225fbb2bb6b7b45e57" {
		t.Fatal("discovery service section changed")
	}
	for _, dep := range []string{"Requires=", "After="} {
		if !strings.Contains(unit, dep+"inventory-collector-discover-check.service\n") {
			t.Fatal(dep)
		}
	}
	for _, name := range []string{"inventory-collector.service", "inventory-collector-containers.service", "inventory-collector-discover.service"} {
		if !strings.Contains(unitData(t, name), "\nTasksMax=64\n") {
			t.Fatal(name)
		}
	}
	run := unitData(t, "inventory-collector.service")
	for _, s := range []string{"ProtectProc=invisible", "SupplementaryGroups=inventory-discovery-read", "After=network-online.target inventory-collector-discover.service", "BindReadOnlyPaths=/etc/inventory-collector"} {
		if !strings.Contains(run, s) {
			t.Error(s)
		}
	}
	if strings.Contains(run, "inventory-container-read") || strings.Contains(run, "containers.tsv") {
		t.Fatal("list exposed")
	}
}

func TestInstallPreviewDiscoveryGroup(t *testing.T) {
	const group = "SupplementaryGroups=inventory-discovery-read"
	sender := unitData(t, "inventory-collector.service")
	if strings.Count(sender, "SupplementaryGroups=") != 1 || !strings.Contains(sender, "\n"+group+"\n") {
		t.Fatal("unexpected sender groups")
	}

	// Expand the installer's actual arguments, substituting printf for systemd-run.
	_, rest, found := strings.Cut(unitData(t, "../install/install.sh"), "\nsystemd-run ")
	args, _, end := strings.Cut(rest, " \\\n  || fail ")
	if !found || !end {
		t.Fatal("missing preview command")
	}
	cmd := exec.Command("/bin/sh", "-efu", "-c", `printf '%s\n' `+args)
	cmd.Env = []string{"PATH=/nonexistent", "BIN=/usr/local/bin/inventory-collector", "binds=/a /b", "work=/tmp"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	argv := string(out)
	if !strings.HasSuffix(argv, "\n/usr/local/bin/inventory-collector\nprint\n--pretty\n") {
		t.Fatal("expected collector preview")
	}
	if strings.Contains(argv, "inventory-container-read") || strings.Contains(argv, "docker") {
		t.Fatal("container group exposed to preview")
	}
	if strings.Count(argv, "SupplementaryGroups=") != 1 || !strings.Contains(argv, "\n--property\n"+group+"\n") {
		t.Fatal("preview must have only the sender discovery read group")
	}
}

const goodShow = `User=inventory-discovery
AmbientCapabilities=cap_dac_read_search
CapabilityBoundingSet=cap_dac_read_search
ProcSubset=pid
RestrictAddressFamilies=
SystemCallFilter=access read write
MountFlags=private
PrivateMounts=yes
ReadWritePaths=/var/lib/inventory-collector-discovery
TemporaryFileSystem=/tmp:ro /var/tmp:ro
BindReadOnlyPaths=/usr/local/lib/inventory-collector/empty-run:/run:rbind
InaccessiblePaths=-/dev/shm -/dev/mqueue
PrivateTmp=no
PrivateIPC=yes
PrivateDevices=yes
PrivateNetwork=yes
ProtectSystem=strict
ProtectHome=read-only
NoNewPrivileges=yes
RemoveIPC=yes
TasksMax=64
DropInPaths=`

func preflight(t *testing.T, code string, env []string, want bool) {
	t.Helper()
	src, _, ok := strings.Cut(unitData(t, "inventory-collector-discover-check.sh"), "# Installer")
	if !ok {
		t.Fatal("missing checks")
	}
	cmd := exec.Command("/bin/sh", "-c", src+`
systemctl() {
 case "$*" in
   *Version*) echo "$VERSION" ;;
   daemon-reload) return 0 ;;
   *) echo "$SHOW" ;;
 esac
}
busctl() { echo "$BUS"; }
journalctl() {
 case "$*" in
  *show-cursor*) echo "-- cursor: $CURSOR" ;;
  --sync) return 0 ;;
  *) echo "$LOG" ;;
 esac
}
`+code)
	cmd.Env = env
	output, err := cmd.CombinedOutput()
	if (err == nil) != want {
		t.Fatalf("%s wanted %t: %v %s", code, want, err, output)
	}
}
func TestStartPropertiesAndBus(t *testing.T) {
	probe := func(show, bus string, want bool) {
		t.Helper()
		preflight(t, "check_unit", []string{"SHOW=" + show, "BUS=" + bus}, want)
	}
	const good = "(bas) true 0"
	probe(goodShow, good, true)
	probe(strings.Replace(goodShow, "TasksMax=64", "TasksMax=16", 1), good, false)
	for _, line := range strings.Split(goodShow, "\n") {
		key, _, _ := strings.Cut(line, "=")
		t.Run(key, func(t *testing.T) {
			probe(strings.Replace(goodShow, line, key+"=~", 1), good, false)
			probe(strings.TrimSpace(strings.Replace(goodShow, line, "", 1)), good, false)
			probe(goodShow+"\n"+line, good, false)
		})
	}
	for _, call := range strings.Fields("connect ptrace pidfd_getfd process_vm_readv process_vm_writev process_madvise kcmp mount umount2 pivot_root") {
		probe(strings.Replace(goodShow, "access read", "access "+call+" read", 1), good, false)
	}
	for _, bus := range []string{"", "(bas) false 0", "(bas) true 1 1"} {
		probe(goodShow, bus, false)
	}
}
func TestStartManagerJournal(t *testing.T) {
	for _, v := range []string{"249", "249.11", "255.4", "249.11-0ubuntu3.23", "255.4-1ubuntu8.19", "257.13-1~deb13u1", "252-79.el9_9.1.alma.1"} {
		preflight(t, "check_manager", []string{"VERSION=" + v}, true)
	}
	for _, v := range []string{"248", "248-79.el9_9.1.alma.1", "unknown", "", "252-", "252.bad", "252-alma", "252-79..el9", "252-79/extra", "252-79.el9\n255.4", " 252", "252.4 ", "249x", "0249"} {
		preflight(t, "check_manager", []string{"VERSION=" + v}, false)
	}
	for _, msg := range []string{"Unknown", "ignoring", "Invalid", "Failed to parse", "started"} {
		preflight(t, "check_reload", []string{"CURSOR=abc", "LOG=inventory-collector-discover.service " + msg}, msg == "started")
	}
	preflight(t, "check_reload", nil, false)
}
func TestStartSourceDescriptors(t *testing.T) {
	for _, change := range []string{"good", "foreign", "mode", "missing", "extra", "link", "parent", "writable"} {
		t.Run(change, func(t *testing.T) {
			root := t.TempDir()
			base := filepath.Join(root, "empty-run")
			incoming := filepath.Join(base, "systemd/incoming")
			if err := os.MkdirAll(incoming, 0755); err != nil {
				t.Fatal(err)
			}
			must := func(err error) {
				if err != nil {
					t.Fatal(err)
				}
			}
			switch change {
			case "mode":
				must(os.Chmod(incoming, 0700))
			case "parent":
				must(os.Chmod(root, 0700))
			case "writable":
				must(os.Chmod(root, 0777))
			case "missing":
				must(os.Remove(incoming))
			case "extra":
				must(os.WriteFile(filepath.Join(incoming, ".hidden"), nil, 0600))
			case "link":
				must(os.Rename(incoming, incoming+"-real"))
				must(os.Symlink(incoming+"-real", incoming))
			}
			code := `
stat() {
  case "$2" in
   %u:%g:%a)
    m=$(command stat -Lc %a "$3") || exit 1
    case "$CHANGE:$m" in
     parent:700|foreign:755) echo "1:1:$m" ;;
     *) echo "0:0:$m" ;;
    esac ;;
   *) command stat "$@" ;;
  esac
}
directory "$ROOT" parent
directory /proc/self/fd/3/empty-run systemd/
directory /proc/self/fd/3/systemd incoming/
directory /proc/self/fd/3/incoming ''
`
			preflight(t, code, []string{"ROOT=" + root, "CHANGE=" + change}, change == "good")
		})
	}
}

func TestSeparateContainerSource(t *testing.T) {
	for _, change := range []string{"good", "missing", "size", "mode", "hardlink", "link", "extra", "incoming"} {
		t.Run(change, func(t *testing.T) {
			root := t.TempDir()
			base := filepath.Join(root, "empty-containers-run")
			sock := filepath.Join(base, "docker.sock")
			must := func(err error) {
				if err != nil {
					t.Fatal(err)
				}
			}
			must(os.MkdirAll(filepath.Join(base, "systemd/incoming"), 0755))
			must(os.WriteFile(sock, nil, 0644))
			switch change {
			case "missing":
				must(os.Remove(sock))
			case "size":
				must(os.WriteFile(sock, []byte("x"), 0644))
			case "mode":
				must(os.Chmod(sock, 0666))
			case "hardlink":
				must(os.Link(sock, filepath.Join(root, "copy")))
			case "link":
				must(os.Remove(sock))
				must(os.Symlink("/dev/null", sock))
			case "extra":
				must(os.Mkdir(filepath.Join(base, "extra"), 0755))
			case "incoming":
				must(os.Chmod(filepath.Join(base, "systemd/incoming"), 0700))
			}
			preflight(t, `
stat(){
 case "$2" in
  %u:%g:%a*) command stat -Lc "$2" "$3" | sed 's/^[0-9]*:[0-9]*:/0:0:/' ;;
  *) command stat "$@" ;;
 esac
}
directory "$ROOT" parent
check_container_source
`, []string{"ROOT=" + root}, change == "good")
		})
	}
}
