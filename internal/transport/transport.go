// Package transport is the only network code of the collector: one outgoing
// HTTPS request, of whose answer nothing but the status code is used.
package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	PathSnapshots    = "/v1/snapshots"
	PathHeartbeats   = "/v1/heartbeats"
	PathObservations = "/v1/observations"

	RequestTimeout = 60 * time.Second
)

// Outcome is what a status code means to the collector.
type Outcome int

const (
	// Accepted: the platform has taken the request (2xx).
	Accepted Outcome = iota
	// Retry: the platform could not take it now (408, 425, 429, 5xx) or was not reached.
	Retry
	// SequenceRejected: the counter is older than what the platform has seen (409).
	SequenceRejected
	// FullRequired: a heartbeat or measurement needs a full inventory (412).
	FullRequired
	// Unauthorized: the identifier of the host is not accepted (401, 403).
	Unauthorized
	// Redirected: the answer points elsewhere; the collector does not follow (3xx).
	Redirected
	// Rejected: the request is not acceptable as it is (other 4xx and everything else).
	Rejected
)

func (o Outcome) String() string {
	return [...]string{"accepted", "retry", "sequence_rejected", "full_required", "unauthorized", "redirect_not_followed", "rejected"}[o]
}

// Classify maps a status code. status 0 means no answer.
func Classify(status int, canRequestFull bool) Outcome {
	switch {
	case status >= 200 && status < 300:
		return Accepted
	case status >= 300 && status < 400:
		return Redirected
	case status == 401 || status == 403:
		return Unauthorized
	case status == 409:
		return SequenceRejected
	case status == 412 && canRequestFull:
		return FullRequired
	case status == 0 || status == 408 || status == 425 || status == 429 || status >= 500:
		return Retry
	}
	return Rejected
}

type Client struct {
	base      *url.URL
	token     string
	userAgent string
	http      *http.Client
}

// New builds the client. roots nil means the certificate authorities of the system.
func New(platformURL, token, version string, roots *x509.CertPool) (*Client, error) {
	base, err := url.Parse(platformURL)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" {
		return nil, errors.New("platform_url: must be an https address")
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	return &Client{
		base:      base,
		token:     token,
		userAgent: "inventory-collector/" + version,
		http: &http.Client{
			Timeout: RequestTimeout,
			// No redirect is followed, to no host: the request and the identifier
			// of the host go to the configured address or nowhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{
				Proxy:                  nil, // no proxy from the environment
				DialContext:            dialer.DialContext,
				TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
				TLSHandshakeTimeout:    15 * time.Second,
				ResponseHeaderTimeout:  30 * time.Second,
				MaxResponseHeaderBytes: 16 << 10,
				DisableKeepAlives:      true,
				DisableCompression:     true,
			},
		},
	}, nil
}

// Target is the destination of the request. Never log it.
func (c *Client) Target(path string) string {
	target := *c.base
	target.Path = strings.TrimRight(target.Path, "/") + path
	return target.String()
}

// Post sends the body and returns the status code. The body of the answer is
// never read: the connection is closed as soon as the status line and the
// headers have arrived. status is 0 if there was no answer.
func (c *Client) Post(ctx context.Context, path string, body []byte) (status int, err error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Target(path), bytes.NewReader(body))
	if err != nil {
		return 0, errors.New("request could not be built")
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", c.userAgent)
	response, err := c.http.Do(request)
	if err != nil {
		// The error of the library can quote the address; the caller logs a class, not the text.
		return 0, errors.New(classifyError(err))
	}
	response.Body.Close()
	return response.StatusCode, nil
}

func classifyError(err error) string {
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var verification *tls.CertificateVerificationError
	var netErr net.Error
	switch {
	case errors.As(err, &unknownAuthority), errors.As(err, &hostname), errors.As(err, &invalid), errors.As(err, &verification):
		return "certificate_not_trusted"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	}
	return "no_connection"
}
