package app

import (
	"errors"
	"reflect"
	"slices"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover"
)

// The collector identity on this route has no inventory key or selection.
// Only run adds a sequence. Preview never opens the sender state.
type observationEnvelope struct {
	SchemaVersion string        `json:"schema_version"`
	Collector     collectorInfo `json:"collector"`
	Sequence      int64         `json:"sequence,omitempty"`
	Collect       []string      `json:"collect"`
	discover.Observations
}

// The discovery can change while direct readers run or a request backs off.
// Reopen through the same ownership, migration, age and hash checks.
func (s *session) generationOK() bool {
	if s.found.Activation == "" {
		return true
	}
	store, err := s.env.Store(s.cfg.DiscoveryDir, s.env.Now())
	if err != nil || store.Activation != s.found.Activation {
		return false
	}
	fresh, err := store.Load(s.cfg)
	return err == nil && reflect.DeepEqual(fresh, s.found)
}

func (s *session) hasMeasurements() bool {
	if s.foundErr != nil || s.found.Reason != "" || s.found.Activation == "" || s.found.Observations.Generation == "" {
		return false
	}
	for _, t := range s.found.Observations.Targets {
		if s.cfg.Enabled(t.ID) && t.Status != detect.StatusNotCollected {
			return true
		}
	}
	return false
}

func (s *session) measurements(sequence int64) ([]byte, error) {
	out := observationEnvelope{
		SchemaVersion: "1",
		Collector:     collectorInfo{Name: CollectorName, Version: s.env.Version, NoNames: &s.cfg.NoNames},
		Collect:       s.cfg.EffectiveCollect(),
		Observations:  s.found.Observations,
		Sequence:      maxSequence,
	}
	// Always budget for the widest valid sequence, including in the preview
	// and on retries. Never mutate the verified generation.
	raw, err := bom.Encode(out)
	if err != nil {
		return nil, err
	}
	if need := len(raw) - maxSeries; need > 0 {
		out.Targets = slices.Clone(out.Targets)
		if out.Ports != nil {
			rows := trimRows(*out.Ports, &out.Targets[2], &need)
			out.Ports = &rows
		}
		if out.Processes != nil {
			p := *out.Processes
			p.Groups = trimRows(p.Groups, &out.Targets[0], &need)
			out.Processes = &p
		}
		if out.Resources != nil {
			r := *out.Resources
			r.Slots = trimRows(r.Slots, &out.Targets[1], &need)
			r.Filesystems = trimRows(r.Filesystems, &out.Targets[1], &need)
			out.Resources = &r
		}
	}
	out.Sequence = sequence
	raw, err = bom.Encode(out)
	if err != nil || len(raw) > maxSeries {
		return nil, errors.New("mandatory observation data exceeds limit")
	}
	return raw, nil
}

func trimRows[T any](rows []T, target *detect.Target, need *int) []T {
	if *need <= 0 || len(rows) == 0 {
		return rows
	}
	*need += 48 // longer status and skipped count
	target.Status = detect.StatusTruncated
	for *need > 0 && len(rows) > 0 {
		last := len(rows) - 1
		b, _ := bom.Encode(rows[last])
		*need -= len(b)
		rows = rows[:last]
		target.Skipped++
	}
	return rows
}
