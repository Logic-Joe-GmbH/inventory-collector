package transport

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestClassify(t *testing.T) {
	for status, want := range map[int]Outcome{
		200: Accepted, 201: Accepted, 202: Accepted, 204: Accepted,
		301: Redirected, 302: Redirected, 307: Redirected, 308: Redirected, 304: Redirected,
		400: Rejected, 404: Rejected, 413: Rejected, 422: Rejected, 412: Rejected, 100: Rejected,
		401: Unauthorized, 403: Unauthorized, 409: SequenceRejected,
		0: Retry, 408: Retry, 425: Retry, 429: Retry, 500: Retry, 502: Retry, 503: Retry, 504: Retry,
	} {
		if got := Classify(status, false); got != want {
			t.Errorf("status %d: %s, expected %s", status, got, want)
		}
	}
	if Classify(412, true) != FullRequired {
		t.Error("412 on a heartbeat asks for the full inventory")
	}
}

func client(t *testing.T, server *httptest.Server) *Client {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	c, err := New(server.URL, "token-0123456789abcdefghij", "0.1.0", pool)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewRequiresHTTPS(t *testing.T) {
	for _, address := range []string{"http://ingest.example.test", "ingest.example.test", "", "https://"} {
		if _, err := New(address, "t", "v", nil); err == nil {
			t.Errorf("%q was accepted", address)
		}
	}
	c, err := New("https://ingest.example.test/base/", "t", "v", nil)
	if err != nil || c.Target(PathSnapshots) != "https://ingest.example.test/base/v1/snapshots" {
		t.Errorf("target: %v", err)
	}
}

// The body of the answer is not read: an answer that never ends does not hold
// the collector, and nothing of it reaches the caller.
func TestPostDoesNotReadTheAnswer(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		w.(http.Flusher).Flush()
		chunk := make([]byte, 64<<10)
		for {
			select {
			case <-release:
				return
			case <-r.Context().Done():
				return
			default:
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		}
	}))
	defer server.Close()
	defer close(release)

	started := time.Now()
	status, err := client(t, server).Post(context.Background(), PathSnapshots, []byte(`{}`))
	if err != nil || status != http.StatusAccepted {
		t.Fatalf("status %d, %v", status, err)
	}
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Errorf("the endless answer held the collector for %s", elapsed)
	}
}

func TestPostReportsNoConnectionWithoutDetails(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	c := client(t, server)
	server.Close()
	status, err := c.Post(context.Background(), PathHeartbeats, []byte(`{}`))
	if status != 0 || err == nil || err.Error() != "no_connection" {
		t.Errorf("status %d, error %v", status, err)
	}
}

func TestPostDoesNotUseAProxyFromTheEnvironment(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer server.Close()
	if status, err := client(t, server).Post(context.Background(), PathSnapshots, []byte(`{}`)); err != nil || status != 204 {
		t.Errorf("status %d, %v", status, err)
	}
}

type replyBody struct{ read, closed bool }

func (b *replyBody) Read([]byte) (int, error) {
	b.read = true
	return 0, context.Canceled
}

func (b *replyBody) Close() error {
	b.closed = true
	return nil
}

func (b *replyBody) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 412, Body: b, Request: r}, nil
}

func TestObservationReplyUnread(t *testing.T) {
	b := &replyBody{}
	c, err := New("https://ingest.example.test", "bait", "0.6.0", nil)
	if err != nil {
		t.Fatal(err)
	}
	c.http.Transport = b
	status, err := c.Post(context.Background(), PathObservations, nil)
	if err != nil || status != 412 || !b.closed || b.read {
		t.Fatal("response was read or left open")
	}
}

func TestInterruptedObservation(t *testing.T) {
	for _, slow := range []bool{false, true} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if slow {
				<-r.Context().Done()
				return
			}
			panic(http.ErrAbortHandler)
		}))
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		code, err := client(t, server).Post(ctx, PathObservations, nil)
		cancel()
		server.Close()
		if err == nil || code != 0 || Classify(code, false) != Retry || slow && err.Error() != "timeout" || !slow && err.Error() != "no_connection" {
			t.Fatal("wrong interrupted response", code, err)
		}
	}
}
