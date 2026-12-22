package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/observe"
	"github.com/logic-joe-gmbh/inventory-collector/internal/state"
	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
	"github.com/logic-joe-gmbh/inventory-collector/internal/transport"
)

func sampleValues(hidden bool) observe.Values {
	g := observe.Group{Name: "nginx", Owner: "system:999", Count: 1, RSS: 1024, CPU: 0.5, OldestStart: fixedNow.Format(time.RFC3339)}
	if hidden {
		g.Name, g.Key = "", identity.LocalKey(strings.Repeat("a", 64))
	}
	return observe.Values{
		Processes: &observe.Processes{Groups: []observe.Group{g}, KernelThreads: 2},
		Resources: &observe.Resources{RAM: 1024, RAMFree: 2, Load: [3]float64{0, 1, 2}, Cores: 1, Filesystems: []observe.Filesystem{}, Slots: []observe.Memory{}},
		Ports:     &[]observe.Port{{Protocol: "tcp", Owner: "person", Binding: "address", Port: 443}},
	}
}

// Use a real committed discovery generation. On a synthetic host there is
// no ambient registry, so inject the measured rows and their exact reference.
func measuredHost(t *testing.T, server *receiver, hidden bool) *discoveryHost {
	t.Helper()
	h := buildDiscoveryHostAt(t, server.server.URL)
	h.Config["collect"] = []string{"processes", "resources", "ports"}
	h.Config["no_names"] = hidden
	h.WriteConfig(t)
	h.WriteState(t, 70, "")
	scan := newInvocation(h.Host, nil, "discover")
	if activate(scan.env) != exitOK {
		t.Fatal("discovery failed")
	}
	fillMeasurements(t, h, hidden)
	return h
}

func fillMeasurements(t *testing.T, h *discoveryHost, hidden bool) {
	t.Helper()
	file := filepath.Join(h.dir, "current", "observations.json")
	old, err := os.ReadFile(file)
	var obs discover.Observations
	if err != nil || json.Unmarshal(old, &obs) != nil {
		t.Fatal("missing measurements file")
	}
	obs.Values = sampleValues(hidden)
	for i := range obs.Targets {
		obs.Targets[i].Status = "read"
	}
	data, err := json.Marshal(obs)
	if err != nil {
		t.Fatal("cannot create measurements")
	}
	replaceSeries(t, h, old, data)
}

func replaceSeries(t *testing.T, h *discoveryHost, old, data []byte) {
	t.Helper()
	file := filepath.Join(h.dir, "current", "observations.json")
	if err := os.WriteFile(file, data, 0640); err != nil {
		t.Fatal(err)
	}
	ref := func(b []byte) []byte {
		return []byte(fmt.Sprintf(`"observations":{"bytes":%d,"sha256":"%s"}`, len(b), bom.Checksum(b)))
	}
	list := filepath.Join(h.dir, "current", "applications.json")
	manifest, err := os.ReadFile(list)
	if err != nil || !bytes.Contains(manifest, ref(old)) || os.WriteFile(list, bytes.Replace(manifest, ref(old), ref(data), 1), 0640) != nil {
		t.Fatal("missing measurements reference")
	}
}

func TestPreviewMatchesBothRequests(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		server := newReceiver(t, nil)
		h := measuredHost(t, server, hidden)
		preview := newInvocation(h.Host, nil, "print", "--pretty")
		plain := newInvocation(h.Host, nil, "print")
		var pair map[string]map[string]any
		var inventory map[string]any
		if Run(preview.env) != exitOK || Run(plain.env) != exitOK || json.Unmarshal(preview.stdout.Bytes(), &pair) != nil ||
			json.Unmarshal(plain.stdout.Bytes(), &inventory) != nil || !reflect.DeepEqual(inventory, pair["inventory"]) || len(pair) != 2 {
			t.Fatal("preview or SSH envelope differs", preview.stderr)
		}
		if len(server.requests()) != 0 {
			t.Fatal("preview sent data")
		}
		for _, inv := range []invocation{preview, plain} {
			for _, name := range inv.files.open {
				if name == h.TokenFile || name == h.StateFile || name == h.LogFile {
					t.Fatal("preview opened sender state")
				}
			}
		}
		send := mustRun(t, h.Host, server.roots(), exitOK)
		got := server.requests()
		if len(got) != 2 || got[1].Path != "POST /v1/observations" {
			t.Fatal("missing measurements", send.stderr)
		}
		for i, name := range []string{"inventory", "observations"} {
			if sequenceOf(t, got[i]) != int64(71+i) || got[i].Authorization != "Bearer "+testhost.Token || got[i].ContentType != "application/json" {
				t.Fatal("request headers or counter")
			}
			delete(got[i].Envelope, "sequence")
			if !reflect.DeepEqual(got[i].Envelope, pair[name]) {
				t.Fatal("preview differs from POST", name)
			}
		}
		data := got[1].Body
		if got[1].Envelope["schema_version"] != "1" || got[1].Envelope["collected_at"] != fixedNow.Format(time.RFC3339) ||
			bytes.Contains(data, []byte(`"name":"nginx"`)) == hidden || bytes.Contains(data, []byte("key_id")) || inventory["processes"] != nil {
			t.Fatal("wrong observation projection")
		}
		log, err := os.ReadFile(h.LogFile)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range [][]byte{log, preview.stdout.Bytes(), preview.stderr.Bytes(), plain.stdout.Bytes(), send.stdout.Bytes(), send.stderr.Bytes(), data} {
			assertNoMarker(t, h.Host, "observations", b)
			for _, bait := range []string{server.server.URL, h.Root, testhost.Token, "192.0.2.1", `"comm"`, strings.Repeat("01", 32)} {
				if bytes.Contains(b, []byte(bait)) {
					t.Fatal("bait escaped")
				}
			}
		}
		mustRun(t, h.Host, server.roots(), exitOK)
		if len(server.requests()) != 3 || server.requests()[2].Path != "POST /v1/snapshots" {
			t.Fatal("activation reused")
		}
	}
}

func TestObservationReplies(t *testing.T) {
	for _, tc := range []struct{ status, calls, code int }{
		{200, 1, 0}, {202, 1, 0}, {204, 1, 0}, {299, 1, 0}, {302, 1, 1}, {307, 1, 1}, {400, 1, 1},
		{401, 1, 1}, {403, 1, 1}, {408, 3, 1}, {409, 2, 1}, {412, 1, 0}, {413, 1, 1}, {425, 3, 1},
		{429, 3, 1}, {500, 3, 1}, {503, 3, 1},
	} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			var h *discoveryHost
			cfg := config.Config{Collect: []string{"processes", "resources", "ports"}}
			families := cfg.EffectiveCollect()
			selection := (content{collect: &families, noNames: &cfg.NoNames}).selectionChecksum()
			server := newReceiver(t, func(i int, r request, w http.ResponseWriter) {
				if i == 1 {
					w.WriteHeader(202)
					return
				}
				cur, ok := state.Load(fsaccess.OS{}, h.StateFile)
				if !ok || cur.Sequence != sequenceOf(t, r) || cur.ObservationGeneration != r.Envelope["generation"] || cur.ContentSHA256 == "" || cur.SelectionSHA256 != selection {
					t.Error("reservation missing before send")
				}
				if bytes.Contains(r.Body, []byte("selection_sha256")) {
					t.Error("local comparison value leaked")
				}
				w.Header().Set("Location", "/bait")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte("BAIT-ANSWER"))
			})
			h = measuredHost(t, server, false)
			run := mustRun(t, h.Host, server.roots(), tc.code)
			got := server.requests()
			cur, ok := state.Load(fsaccess.OS{}, h.StateFile)
			if !ok || len(got) != tc.calls+1 || cur.ContentSHA256 != got[0].Envelope["content_sha256"] ||
				cur.SelectionSHA256 != selection || cur.ForceFull != (tc.status == 412) || cur.Sequence != sequenceOf(t, got[len(got)-1]) {
				t.Fatal("wrong receipt or attempts", len(got))
			}
			for i := 1; i < len(got); i++ {
				if sequenceOf(t, got[i]) <= sequenceOf(t, got[i-1]) || got[i].Path != "POST /v1/observations" || got[i].Envelope["generation"] != cur.ObservationGeneration {
					t.Fatal("replay or redirect")
				}
			}
			log, _ := os.ReadFile(h.LogFile)
			if strings.Contains(run.stderr.String()+string(log), "BAIT-ANSWER") || !strings.Contains(string(log), fmt.Sprintf(`"request":2,"retry":%d`, tc.calls-1)) {
				t.Fatal("invalid log")
			}
		})
	}
}

func TestUnavailableDiscoveryAndSSH(t *testing.T) {
	for _, mode := range []string{"disabled", "stale", "owner", "pending", "failed", "ssh"} {
		t.Run(mode, func(t *testing.T) {
			server := newReceiver(t, nil)
			h := measuredHost(t, server, true)
			if mode == "disabled" {
				h.Config["collect"] = []string{}
				h.WriteConfig(t)
				if activate(newInvocation(h.Host, nil, "discover").env) != exitOK {
					t.Fatal("disabled discovery")
				}
			}
			for _, args := range [][]string{{"print"}, {"print", "--pretty"}, {"run"}} {
				inv := newInvocation(h.Host, server.roots(), args...)
				base := inv.env.Store
				inv.env.Store = func(dir string, now time.Time) (discover.Store, error) {
					store, err := base(dir, now)
					switch mode {
					case "ssh":
						return discover.Store{}, os.ErrPermission
					case "pending":
						return discover.Store{}, errors.New("BAIT-pending")
					case "stale":
						store.Now = now.Add(16 * time.Minute)
					case "owner":
						store.UID++
					case "failed":
						store.Activation = strings.Repeat("b", 32)
					}
					return store, err
				}
				if Run(inv.env) != exitOK || strings.Contains(inv.stderr.String(), "BAIT") {
					t.Fatal("cannot report host")
				}
				body := inv.stdout.Bytes()
				if args[0] == "run" {
					if len(server.requests()) != 1 {
						t.Fatal("unexpected observation")
					}
					body = server.requests()[0].Body
				}
				var e printedEnvelope
				if json.Unmarshal(body, &e) != nil || e.status("os-release") != "read" || e.status("containers") != "not_collected" ||
					mode != "disabled" && e.status("discovery") != "invalid" && e.status("discovery") != "stale" ||
					bytes.Contains(body, []byte(`"observations"`)) {
					t.Fatal("missing gap or extra measurements", e.status("discovery"), e.status("containers"))
				}
			}
		})
	}
}

type postFunc func(context.Context, string, []byte) (int, error)

func (f postFunc) Post(ctx context.Context, path string, body []byte) (int, error) {
	return f(ctx, path, body)
}

func verified(t *testing.T, h *discoveryHost) (*session, content) {
	t.Helper()
	env := newInvocation(h.Host, nil, "run").env
	s := &session{env: env, guard: fsaccess.NewGuard(env.Files)}
	if err := s.load(h.ConfigPath); err != nil || !s.hasMeasurements() {
		t.Fatal("invalid fixture", err)
	}
	what, _, _, err := s.collect()
	if err != nil || !s.hasMeasurements() {
		t.Fatal("missing verified data")
	}
	return s, what
}

// Simulate termination by unwinding at the durable transitions. Never carry
// in-memory values into the restart. The restart runs the actual subcommand.
func TestInterruptions(t *testing.T) {
	for _, tc := range []struct {
		stop     string
		sequence int64
		calls    int
		receipt  bool
	}{
		{"before-reserve", 70, 0, false},
		{"after-reserve", 71, 0, false},
		{"sending", 71, 1, false},
		{"before-receipt", 71, 1, false},
		{"after-receipt", 71, 1, true},
		{"reserved-observation", 72, 1, true},
		{"sending-observation", 72, 2, true},
		{"answered-observation", 72, 2, true},
		{"saved-observation", 72, 2, true},
	} {
		t.Run(tc.stop, func(t *testing.T) {
			server := newReceiver(t, nil)
			h := measuredHost(t, server, false)
			s, what := verified(t, h)
			calls := 0
			stop := func(point string) {
				if point == tc.stop {
					panic(point)
				}
			}
			func() {
				defer func() {
					if recover() != tc.stop {
						t.Fatal("interruption not reached")
					}
				}()
				unlock, err := state.Lock(h.StateFile)
				if err != nil {
					t.Fatal(err)
				}
				defer unlock()
				if !discover.Claim(filepath.Dir(h.StateFile), s.found.Activation) {
					t.Fatal("claim")
				}
				cur, _ := state.Load(s.guard, h.StateFile)
				d := delivery{session: s, current: cur}
				d.log = func(e journalEntry) error {
					if e.Action == "snapshot" {
						if e.Result == "sending" {
							stop("after-reserve")
						}
						if e.Result == "accepted" {
							stop("before-receipt")
						}
					} else if e.Result == "sending" {
						stop("reserved-observation")
					} else {
						stop("answered-observation")
					}
					return nil
				}
				d.client = postFunc(func(_ context.Context, path string, _ []byte) (int, error) {
					calls++
					if path == transport.PathSnapshots {
						stop("sending")
					} else {
						stop("sending-observation")
					}
					return 202, nil
				})
				stop("before-reserve")
				if err := d.submit(what, false, false); err != nil {
					t.Fatal(err)
				}
				stop("after-receipt")
				if err := d.submit(what, false, true); err != nil {
					t.Fatal(err)
				}
				stop("saved-observation")
			}()
			sequence, receipt := readState(t, h.Host)
			if sequence != tc.sequence || calls != tc.calls || (receipt == what.checksum) != tc.receipt {
				t.Fatal("state at interruption", sequence, calls)
			}
			mustRun(t, h.Host, server.roots(), exitOK)
			q := server.requests()
			if len(q) != 1 || q[0].Path != "POST /v1/snapshots" || sequenceOf(t, q[0]) != sequence+1 {
				t.Fatal("wrong restart")
			}
			if n, sum := readState(t, h.Host); n != sequence+1 || sum != q[0].Envelope["content_sha256"] {
				t.Fatal("missing restart receipt")
			}
		})
	}
}

func TestGenerationReservationAndFallback(t *testing.T) {
	server := newReceiver(t, nil)
	h := measuredHost(t, server, true)
	s, what := verified(t, h)
	var paths []string
	var requests []int
	submit := func(status ...int) {
		t.Helper()
		cur, _ := state.Load(s.guard, h.StateFile)
		d := delivery{session: s, current: cur}
		d.log = func(e journalEntry) error {
			if e.Result == "sending" {
				requests = append(requests, e.Request)
			}
			return nil
		}
		d.client = postFunc(func(_ context.Context, path string, body []byte) (int, error) {
			paths = append(paths, path)
			if len(status) == 0 {
				t.Fatal("extra request")
			}
			code := status[0]
			status = status[1:]
			return code, nil
		})
		if err := d.send(what); err != nil || len(status) != 0 {
			t.Fatal("missing request", err)
		}
	}
	// The receipt is already current but this generation is new.
	if err := state.Save(h.StateFile, state.State{Sequence: 70, ContentSHA256: what.checksum, HostStateSHA256: what.hostStateChecksum, LivepatchSHA256: what.livepatchChecksum, SelectionSHA256: what.selectionChecksum()}); err != nil {
		t.Fatal(err)
	}
	submit(412, 503, 202, 503, 429, 412)
	cur, _ := state.Load(s.guard, h.StateFile)
	if !cur.ForceFull || cur.Sequence != 76 || cur.ContentSHA256 != what.checksum {
		t.Fatal("412 did not preserve the receipt")
	}
	// Even with the original discovery available, only one new measurement.
	submit(202)
	submit(202)
	if !reflect.DeepEqual(requests, []int{1, 2, 2, 3, 3, 3, 1, 1}) || !reflect.DeepEqual(paths, []string{
		transport.PathHeartbeats, transport.PathSnapshots, transport.PathSnapshots,
		transport.PathObservations, transport.PathObservations, transport.PathObservations,
		transport.PathSnapshots, transport.PathHeartbeats,
	}) {
		t.Fatal("wrong logical requests")
	}
}

func TestMeasurementEnvelopeBudget(t *testing.T) {
	s := &session{env: Env{Version: "0.6.0"}, cfg: &config.Config{NoNames: true}}
	obs := &s.found.Observations
	obs.Stamp = discover.Stamp{Generation: "gen-1234567890abcdef", Collected: fixedNow}
	obs.Values = sampleValues(true)
	for _, id := range []string{"processes", "resources", "ports"} {
		obs.Targets = append(obs.Targets, detect.Target{ID: id, Kind: id, Status: "read"})
	}
	base := obs.Processes.Groups[0]
	for i := 1; i < 2000; i++ {
		g := base
		g.Slot = identity.SlotKey(strings.Repeat("b", 64))
		g.Key = identity.LocalKey(fmt.Sprintf("%064x", i))
		obs.Processes.Groups = append(obs.Processes.Groups, g)
	}
	ports := make([]observe.Port, 0, 4096)
	obs.Ports = &ports
	for i := 1; i <= 4096; i++ {
		ports = append(ports, observe.Port{Protocol: "tcp", Owner: "root", Binding: "loopback", Port: uint16(i), Slot: identity.SlotKey(strings.Repeat("b", 64))})
	}
	for i := range 512 {
		obs.Resources.Filesystems = append(obs.Resources.Filesystems, observe.Filesystem{Key: identity.LocalKey(fmt.Sprintf("%064x", i+1)), Type: "ext4"})
	}
	// Keep the stored generation admissible. It is the additional wire
	// fields alone that must cross the limit and trigger truncation.
	original, _ := bom.Encode(obs)
	size := len(original)
	for size > maxSeries && len(ports) > 0 {
		last := len(ports) - 1
		row, _ := bom.Encode(ports[last])
		size -= len(row) + 1
		ports = ports[:last]
	}
	original, _ = bom.Encode(obs)
	before := len(ports)
	if len(original) > maxSeries || len(original) < maxSeries-160 || before == 0 {
		t.Fatal("wrong fixture size", len(original))
	}
	data, err := s.measurements(maxSequence)
	var got observationEnvelope
	if err != nil || len(data) > 1<<20 || json.Unmarshal(data, &got) != nil || got.Targets[2].Status != "truncated" ||
		len(*got.Ports)+got.Targets[2].Skipped != before || obs.Targets[2].Status != "read" || len(*obs.Ports) != before {
		t.Fatal("truncation not accounted for", len(data), err)
	}
	t.Logf("generation=%d envelope=%d omitted=%d", len(original), len(data), got.Targets[2].Skipped)
}

func TestRecordedObservation(t *testing.T) {
	s := &session{env: Env{Version: "0.6.0"}, cfg: &config.Config{Collect: []string{"processes", "resources", "ports"}}}
	obs := &s.found.Observations
	obs.Stamp = discover.Stamp{Generation: "gen-1234567890abcdef", Collected: fixedNow}
	obs.Values = sampleValues(false)
	for _, id := range s.cfg.Collect {
		obs.Targets = append(obs.Targets, detect.Target{ID: id, Kind: id, Status: "read"})
	}
	want, err := os.ReadFile("testdata/observations.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.measurements(1)
	if err != nil || !bytes.Equal(got, bytes.TrimSpace(want)) {
		t.Fatal("wire data differs from importer fixture", err)
	}
}

func TestObservationTamperWithMatchingHash(t *testing.T) {
	server := newReceiver(t, nil)
	h := measuredHost(t, server, false)
	raw, err := os.ReadFile(filepath.Join(h.dir, "current", "observations.json"))
	if err != nil {
		t.Fatal(err)
	}
	altered := bytes.Replace(raw, []byte(`"name":"nginx"`), []byte(`"name":"nginx","comm":"/srv/BAIT","address":"192.0.2.1"`), 1)
	if bytes.Equal(raw, altered) {
		t.Fatal("fixture not altered")
	}
	replaceSeries(t, h, raw, altered)
	preview := newInvocation(h.Host, nil, "print", "--pretty")
	if Run(preview.env) != exitOK {
		t.Fatal("missing preview")
	}
	run := mustRun(t, h.Host, server.roots(), exitOK)
	log, err := os.ReadFile(h.LogFile)
	if err != nil || len(server.requests()) != 1 {
		t.Fatal("invalid number of requests")
	}
	for _, data := range [][]byte{server.requests()[0].Body, preview.stdout.Bytes()} {
		var e printedEnvelope
		if json.Unmarshal(data, &e) != nil || e.status("discovery") != "invalid" || e.status("containers") != "not_collected" {
			t.Fatal("tampered generation accepted")
		}
	}
	for _, data := range [][]byte{server.requests()[0].Body, log, preview.stdout.Bytes(), preview.stderr.Bytes(), run.stdout.Bytes(), run.stderr.Bytes()} {
		for _, marker := range []string{"192.0.2.1", "/srv/BAIT", "comm\"", h.Root, testhost.Token} {
			if bytes.Contains(data, []byte(marker)) {
				t.Fatal("bait escaped")
			}
		}
	}
}

func TestGenerationChangesDuringDelivery(t *testing.T) {
	for _, status := range []int{202, 503} {
		server := newReceiver(t, nil)
		h := measuredHost(t, server, false)
		s, what := verified(t, h)
		current, _ := state.Load(s.guard, h.StateFile)
		d := delivery{session: s, current: current, log: func(journalEntry) error { return nil }}
		calls := 0
		d.client = postFunc(func(context.Context, string, []byte) (int, error) {
			calls++
			s.env.Store = func(string, time.Time) (discover.Store, error) {
				return discover.Store{}, errors.New("BAIT")
			}
			return status, nil
		})
		if err := d.send(what); err == nil || strings.Contains(err.Error(), "BAIT") || calls != 1 {
			t.Fatal("reused invalid generation")
		}
		if n, sum := readState(t, h.Host); n != 71 || (sum == what.checksum) != (status == 202) {
			t.Fatal("wrong receipt after generation change")
		}
	}
}

func TestCounterDamageStopsDelivery(t *testing.T) {
	server := newReceiver(t, nil)
	h := testhost.Build(t, server.server.URL)
	const broken = `{"sequence":99999999999,`
	if err := os.WriteFile(h.StateFile, []byte(broken), 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		run := mustRun(t, h, server.roots(), exitFailed)
		data, err := os.ReadFile(h.StateFile)
		if err != nil || string(data) != broken || len(server.requests()) != 0 || !strings.Contains(run.stderr.String(), "cannot verify last counter") {
			t.Fatal("damaged state reset the counter")
		}
	}
	// Simulate restoring an independently verified reservation above the clock.
	h.WriteState(t, 99999999999, "")
	mustRun(t, h, server.roots(), exitOK)
	got := server.requests()
	if len(got) != 1 || got[0].Path != "POST /v1/snapshots" || sequenceOf(t, got[0]) != 100000000000 {
		t.Fatal("recovery did not advance from the verified counter")
	}
}
