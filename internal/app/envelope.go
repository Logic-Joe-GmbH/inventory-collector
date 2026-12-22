package app

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
)

const (
	SchemaVersion = "2"
	CollectorName = "inventory-collector"
)

type collectorInfo struct {
	Collect *[]string `json:"collect,omitempty"`
	NoNames *bool     `json:"no_names,omitempty"`
	Name    string    `json:"name"`
	Version string    `json:"version"`
	KeyID   string    `json:"key_id,omitempty"`
}

// envelope is the body of both requests.
// A heartbeat has neither "targets" nor "bom". Members may be added later, for
// example "signature"; a receiver ignores members it does not know.
type envelope struct {
	SchemaVersion string        `json:"schema_version"`
	Collector     collectorInfo `json:"collector"`
	CollectedAt   string        `json:"collected_at"`
	// Sequence is the counter of a request that is sent. The output of print
	// carries none: nothing is sent, so nothing is counted.
	Sequence  int64  `json:"sequence,omitempty"`
	HostLabel string `json:"host_label"`
	// ContentSHA256 is the SHA-256 of the content: {"targets":…,"bom":…}, the
	// members exactly as they stand in the body, as since 0.1.0.
	ContentSHA256 string `json:"content_sha256"`
	// HostStateSHA256 (since 0.2.0) is the SHA-256 of
	// {"running_kernel":…,"reboot_required":…}, the two members of "host_state"
	// as they stand in the body; the start is left out (it moves by a second).
	// A sum of its own, so that a platform that does not know "host_state"
	// passes over both and still accepts the inventory.
	HostStateSHA256 string          `json:"host_state_sha256,omitempty"`
	Targets         json.RawMessage `json:"targets,omitempty"`
	BOM             json.RawMessage `json:"bom,omitempty"`
	HostState       json.RawMessage `json:"host_state,omitempty"`
}

// content is what the checksum covers: the status of every target and the
// document. A target that turns unreadable or stale changes the checksum, so
// the platform learns of it with a full inventory, not with a heartbeat. The
// state of the host has a checksum of its own; bootedAt is remembered beside it.
type content struct {
	started           time.Time
	keyID             string
	collect           *[]string
	configuredOnly    bool
	noNames           *bool
	targets           []byte
	document          []byte
	hostState         []byte
	checksum          string
	hostStateChecksum string
	livepatchChecksum string
	bootedAt          string
}

// Local comparison only. EffectiveCollect emits the closed family names in
// canonical order (none contains a comma). An empty selection and an open
// policy are explicit values, distinct from a missing legacy receipt.
func (c content) selectionChecksum() string {
	if c.collect == nil || c.noNames == nil {
		return ""
	}
	scope := strconv.FormatBool(*c.noNames) + ":" + strings.Join(*c.collect, ",")
	if c.configuredOnly {
		// The same application bytes can come from either path. Never
		// acknowledge an earlier automatic scan after it was disabled.
		scope += ":configured"
	}
	return bom.Checksum([]byte(scope))
}

func newContent(targets []detect.Target, document *bom.Document, hostState detect.HostState) (content, error) {
	if targets == nil {
		targets = []detect.Target{}
	}
	encodedTargets, err := bom.Encode(targets)
	if err != nil {
		return content{}, err
	}
	encodedDocument, err := bom.Encode(document)
	if err != nil {
		return content{}, err
	}
	encodedState, err := bom.Encode(hostState)
	if err != nil {
		return content{}, err
	}
	kernel, err := bom.Encode(hostState.RunningKernel)
	if err != nil {
		return content{}, err
	}
	reboot, err := bom.Encode(hostState.RebootRequired)
	if err != nil {
		return content{}, err
	}
	hashed := make([]byte, 0, len(encodedTargets)+len(encodedDocument)+24)
	hashed = append(hashed, `{"targets":`...)
	hashed = append(hashed, encodedTargets...)
	hashed = append(hashed, `,"bom":`...)
	hashed = append(hashed, encodedDocument...)
	hashed = append(hashed, '}')
	// A new kernel or a restart that is due change the sum of the state: the
	// platform learns of them with a full inventory, not with a heartbeat.
	state := make([]byte, 0, len(kernel)+len(reboot)+40)
	state = append(state, `{"running_kernel":`...)
	state = append(state, kernel...)
	state = append(state, `,"reboot_required":`...)
	state = append(state, reboot...)
	state = append(state, '}')
	return content{
		targets: encodedTargets, document: encodedDocument, hostState: encodedState,
		checksum: bom.Checksum(hashed), hostStateChecksum: bom.Checksum(state),
		bootedAt: hostState.BootedAt.Value,
	}, nil
}

// newEnvelope builds a body. sequence 0 leaves the counter out (print); full
// false builds a heartbeat.
func newEnvelope(version, hostLabel string, collected time.Time, sequence int64, what content, full bool) ([]byte, error) {
	if collected.IsZero() {
		return nil, errors.New("missing collection time")
	}
	body := envelope{
		SchemaVersion:   SchemaVersion,
		Collector:       collectorInfo{Name: CollectorName, Version: version, KeyID: what.keyID, Collect: what.collect, NoNames: what.noNames},
		CollectedAt:     collected.UTC().Format(time.RFC3339),
		Sequence:        sequence,
		HostLabel:       hostLabel,
		ContentSHA256:   what.checksum,
		HostStateSHA256: what.hostStateChecksum,
	}
	if full {
		body.Targets, body.BOM, body.HostState = what.targets, what.document, what.hostState
	}
	return bom.Encode(body)
}
