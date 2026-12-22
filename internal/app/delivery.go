package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/state"
	"github.com/logic-joe-gmbh/inventory-collector/internal/transport"
)

const (
	maxRequests  = 4
	maxHeartbeat = 16 << 10
	maxSequence  = 1<<53 - 1
	maxSeries    = 1 << 20
)

type poster interface {
	Post(context.Context, string, []byte) (int, error)
}

// One delivery owns the state lock through all requests, including backoff.
type delivery struct {
	*session
	client  poster
	log     func(journalEntry) error
	current state.State
	request int
}

func (d *delivery) send(what content) error {
	c := &d.current
	// Persist the uncertainty with the counter before a switch. A lost
	// response followed by a switch back can have the same content hash.
	if c.SelectionSHA256 != what.selectionChecksum() {
		c.ForceFull = true
	}
	heartbeat := !c.ForceFull && c.ContentSHA256 == what.checksum && c.HostStateSHA256 == what.hostStateChecksum &&
		c.LivepatchSHA256 == what.livepatchChecksum && !restartedSince(c.BootedAt, what.bootedAt)
	obs := d.found.Observations
	measure := d.hasMeasurements() && c.ObservationGeneration != obs.Generation && obs.Collected.After(c.ObservedAt)
	if err := d.submit(what, heartbeat, false); err != nil || !measure {
		return err
	}
	return d.submit(what, false, true)
}

func (d *delivery) submit(what content, heartbeat, measurement bool) error {
	d.request++
	retry, resynchronized := 0, false
	c := &d.current
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if d.request > maxRequests {
			return errors.New("request limit reached")
		}
		if !d.generationOK() {
			return errors.New("discovery changed before delivery")
		}
		now := d.env.Now()
		if measurement {
			c.ObservationGeneration = d.found.Observations.Generation
			c.ObservedAt = d.found.Written
			c.ForceFull = true
		}
		if err := c.Reserve(d.cfg.StateFile, now); err != nil {
			return err
		}
		path, action, limit := transport.PathSnapshots, "snapshot", d.cfg.MaxBodyBytes
		if heartbeat {
			path, action, limit = transport.PathHeartbeats, "heartbeat", min(limit, maxHeartbeat)
		}
		var body []byte
		var err error
		if measurement {
			path, action, limit = transport.PathObservations, "observations", maxSeries
			body, err = d.measurements(c.Sequence)
		} else {
			// A 412 can switch a heartbeat to a full snapshot on the next
			// attempt. Only the heartbeat describes the current send time.
			collected := what.started
			if heartbeat {
				collected = now
			}
			body, err = newEnvelope(d.env.Version, d.cfg.HostLabel, collected, c.Sequence, what, !heartbeat)
		}
		if err != nil {
			return errors.New("request could not be serialized")
		}
		entry := journalEntry{
			Time: now.UTC().Format(time.RFC3339), Action: action, Sequence: c.Sequence,
			Request: d.request, Retry: retry, Bytes: len(body), Result: "sending",
		}
		if !measurement {
			entry.ContentSHA256, entry.HostStateSHA256 = what.checksum, what.hostStateChecksum
		}
		if int64(len(body)) > limit {
			entry.Result = "not_sent_too_large"
			_ = d.log(entry)
			return fmt.Errorf("%s exceeds byte limit (%d)", action, len(body))
		}
		if err := d.log(entry); err != nil {
			return fmt.Errorf("%w; nothing was sent", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), transport.RequestTimeout)
		status, postErr := d.client.Post(ctx, path, body)
		cancel()
		outcome := transport.Classify(status, heartbeat || measurement)
		entry.Status, entry.Result = status, outcome.String()
		if postErr != nil {
			entry.Result = postErr.Error()
		}
		if err := d.log(entry); err != nil {
			return err
		}
		if measurement {
			// A receipt belongs to the inventory alone. Only the independent
			// request for a full inventory can change in this step.
			if outcome == transport.FullRequired {
				return nil
			}
			c.ForceFull = false
			if err := state.Save(d.cfg.StateFile, *c); err != nil {
				return err
			}
		}

		retry++
		switch outcome {
		case transport.Accepted:
			if !heartbeat && !measurement {
				c.ContentSHA256, c.HostStateSHA256 = what.checksum, what.hostStateChecksum
				c.SelectionSHA256 = what.selectionChecksum()
				c.LivepatchSHA256, c.BootedAt, c.ForceFull = what.livepatchChecksum, what.bootedAt, false
				return state.Save(d.cfg.StateFile, *c)
			}
			return nil
		case transport.FullRequired:
			heartbeat = false
			d.request++
			retry = 0
		case transport.SequenceRejected:
			if resynchronized {
				return errors.New("the platform rejected the counter again; see the log")
			}
			resynchronized = true
			c.Sequence = max(c.Sequence, now.Unix())
		case transport.Retry:
			if attempt < maxAttempts {
				d.env.Sleep(retryDelays[attempt-1])
			}
		default:
			return fmt.Errorf("the platform did not accept the %s: %s", action, entry.Result)
		}
	}
	return errors.New("the platform was not reached or did not accept; the next run tries again")
}
