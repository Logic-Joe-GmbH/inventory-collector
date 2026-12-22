package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
)

const (
	listLimit  = 16 << 20
	imageLimit = 2 << 20
	totalLimit = 64 << 20
)

type docker struct {
	ctx       context.Context
	transport *http.Transport
	remaining int64
	images    map[string]labels
	homes     homeSet
}

func socket(ctx context.Context, _, _ string) (net.Conn, error) {
	return new(net.Dialer).DialContext(ctx, "unix", "/run/docker.sock")
}

// One round trip, no proxy, redirect, retry on a reused connection, API
// negotiation or version probe. The transport inflates gzip before counting.
func (d *docker) get(path string, decode func(io.Reader) bool) bool {
	limit := int64(listLimit)
	if path != "/containers/json" {
		id, prefix := strings.CutPrefix(path, "/images/")
		id, suffix := strings.CutSuffix(id, "/json")
		if !prefix || !suffix || !imageID.MatchString(id) {
			return false
		}
		limit = imageLimit
	}
	req, err := http.NewRequestWithContext(d.ctx, "GET", "http://docker"+path, nil)
	if err != nil {
		return false
	}
	res, err := d.transport.RoundTrip(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Content-Encoding") != "" || res.Header.Get("Content-Range") != "" {
		return false
	}
	n := min(limit, d.remaining) + 1
	body := &io.LimitedReader{R: res.Body, N: n}
	ok := decode(body)
	d.remaining -= n - body.N
	return ok && body.N > 0 && d.ctx.Err() == nil
}

func (d *docker) list() ([]instance, string) {
	var rows []container
	if !d.get("/containers/json", func(r io.Reader) bool {
		return containers(r, &rows, d.homes)
	}) {
		return nil, "first_failed"
	}
	out := make([]instance, 0, len(rows))
	for _, row := range rows {
		id := row.ImageID
		image, known := d.images[id]
		if !known {
			if !d.get("/images/"+id+"/json", func(r io.Reader) bool {
				return imageLabels(r, &image)
			}) {
				return nil, "image_failed"
			}
			d.images[id] = image
		}
		row.Slot = identify(row.labels, image)
		row.NameVerified = row.Slot.Kind != "identity_unknown"
		if row.Slot.Kind == "compose" {
			row.NameVerified = row.safeDir && !image.hasDir
		}
		out = append(out, row.instance)
	}
	slices.SortFunc(out, func(a, b instance) int { return strings.Compare(a.ID, b.ID) })
	return out, ""
}

func (d *docker) collect() (rows []instance, code string) {
	defer func() {
		if recover() != nil {
			rows, code = nil, "invalid"
		}
	}()
	first, code := d.list()
	if code != "" {
		return nil, code
	}
	second, failure := d.list()
	ok := failure == ""
	if !ok || !slices.Equal(first, second) {
		return nil, "unconfirmed"
	}
	return first, ""
}
