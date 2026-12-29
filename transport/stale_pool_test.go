package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/tokhive/tee/hub"
	"github.com/tokhive/tee/tee"
	"github.com/tokhive/tee/tunnel"
)

// staleUpstream is an upstream that holds each request until every one of a
// burst has arrived, so that a burst of n opens n connections.
type staleUpstream struct {
	*httptest.Server
	conns, requests atomic.Int32

	mu    sync.Mutex
	open  map[net.Conn]bool
	burst *sync.WaitGroup
}

func newStaleUpstream(t *testing.T, idle time.Duration, secure bool) *staleUpstream {
	t.Helper()
	u := &staleUpstream{open: map[net.Conn]bool{}}
	u.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		u.requests.Add(1)
		u.mu.Lock()
		burst := u.burst
		u.mu.Unlock()
		if burst != nil {
			burst.Done()
			burst.Wait()
		}
		_, _ = io.WriteString(w, "ok")
	}))
	u.Config.IdleTimeout = idle
	u.Config.ConnState = func(c net.Conn, s http.ConnState) {
		u.mu.Lock()
		defer u.mu.Unlock()
		switch s {
		case http.StateNew:
			u.conns.Add(1)
			u.open[c] = true
		case http.StateClosed:
			delete(u.open, c)
		}
	}
	if secure {
		u.StartTLS()
	} else {
		u.Start()
	}
	t.Cleanup(u.Close)
	return u
}

// openConns is how many connections the upstream holds open.
func (u *staleUpstream) openConns() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.open)
}

// pool leaves n idle connections to u in cm's pool.
func (u *staleUpstream) pool(t *testing.T, cm *ChannelManager, req tee.Request, n int) {
	t.Helper()
	burst := &sync.WaitGroup{}
	burst.Add(n)
	u.mu.Lock()
	u.burst = burst
	u.mu.Unlock()
	var calls sync.WaitGroup
	for range n {
		calls.Add(1)
		go func() {
			defer calls.Done()
			if _, err := cm.Do(context.Background(), req, nil); err != nil {
				t.Error("filling the pool:", err)
			}
		}()
	}
	calls.Wait()
	u.mu.Lock()
	u.burst = nil
	u.mu.Unlock()
	if active, idle := poolCounts(t, cm, req); active != n || idle != n {
		t.Fatalf("pool holds %d connections, %d idle; want %d", active, idle, n)
	}
}

func poolCounts(t *testing.T, cm *ChannelManager, req tee.Request) (active, idle int) {
	t.Helper()
	p, ok := cm.poolFor(req)
	if !ok {
		t.Fatal("the manager is closed")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.active, len(p.idle)
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !done(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for", what)
		}
	}
}

// relayTo serves the Hub's relay with every stream bridged to addr, and returns
// its URL.
func relayTo(t *testing.T, addr string) string {
	t.Helper()
	upgrader := websocket.Upgrader{}
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		tunnel.New(tunnel.WrapWS(c), tunnel.Low).Serve(func(s *tunnel.Stream, meta []byte) {
			var open hub.RelayOpen
			upstream, err := net.Dial("tcp", addr)
			if json.Unmarshal(meta, &open) != nil || err != nil {
				_ = s.Close()
				return
			}
			tunnel.Bridge(s, upstream)
		})
	}))
	t.Cleanup(relay.Close)
	return "ws" + strings.TrimPrefix(relay.URL, "http")
}

// TestRelayedConnectionsClosedWhileIdleAreNotReused is what Google's own idle
// window does to the pool: every pooled connection is closed upstream while the
// TEE still counts it as resident. The next request must not fail, however many
// there are, and must reach the upstream once.
func TestRelayedConnectionsClosedWhileIdleAreNotReused(t *testing.T) {
	for _, n := range []int{1, 2, 5} {
		upstream := newStaleUpstream(t, 100*time.Millisecond, true)
		roots := x509.NewCertPool()
		roots.AddCert(upstream.Certificate())
		cm, err := NewChannelManager(ChannelConfig{
			TLSClientConfig: &tls.Config{RootCAs: roots},
			RelayURL:        relayTo(t, upstream.Listener.Addr().String()),
			MaxConnsPerHost: n,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cm.Close() }()

		// Larger than one TLS record, as a real prompt is.
		req := testReq(tee.Request{Method: "POST", Host: "example.com", Path: "/x", Body: []byte(strings.Repeat("a", 200<<10))})
		upstream.pool(t, cm, req, n)
		waitFor(t, "the upstream to close its idle connections", func() bool { return upstream.openConns() == 0 })
		p, _ := cm.poolFor(req)
		waitFor(t, "the closes to cross the tunnel", func() bool {
			p.mu.Lock()
			defer p.mu.Unlock()
			for _, ch := range p.idle {
				if !ch.ended() {
					return false
				}
			}
			return true
		})

		if _, err := cm.Do(context.Background(), req, nil); err != nil {
			t.Fatalf("%d pooled connections closed while idle: %v (%s)", n, err, tee.ClassifyFailure(err, nil, nil))
		}
		if got := upstream.requests.Load(); got != int32(n+1) {
			t.Errorf("%d pooled: the upstream saw %d requests, want %d", n, got, n+1)
		}
		if got := upstream.conns.Load(); got != int32(n+1) {
			t.Errorf("%d pooled: %d connections were opened, want one more than were pooled", n, got)
		}
		if active, idle := poolCounts(t, cm, req); active != 1 || idle != 1 {
			t.Errorf("%d pooled: the pool counts %d connections, %d idle; want only the new one", n, active, idle)
		}
	}
}

// TestRedialNeverTakesAnotherPooledConnection covers the closes the pool cannot
// see coming, on direct sockets: the one retry of a request that met a dead
// connection dials, instead of drawing the next dead one from the pool. It
// does so in the dead connection's slot, so a full pool does not hold it up.
func TestRedialNeverTakesAnotherPooledConnection(t *testing.T) {
	const n = 3
	upstream := newStaleUpstream(t, 0, false)
	cm, err := NewChannelManager(ChannelConfig{Scheme: "http", AllowPlaintext: true, MaxConnsPerHost: n})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cm.Close() }()
	req := testReq(tee.Request{Method: "POST", Host: upstream.Listener.Addr().String(), Path: "/x", Body: []byte("{}")})
	upstream.pool(t, cm, req, n)

	// Reset them, so that the next write on each reports zero bytes.
	upstream.mu.Lock()
	for c := range upstream.open {
		_ = c.(*net.TCPConn).SetLinger(0)
		_ = c.Close()
	}
	upstream.mu.Unlock()
	time.Sleep(100 * time.Millisecond) // let the resets reach the client

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := cm.Do(ctx, req, nil); err != nil {
		t.Fatalf("with %d dead pooled connections: %v", n, err)
	}
	if got := upstream.requests.Load(); got != n+1 {
		t.Errorf("the upstream saw %d requests, want %d", got, n+1)
	}
	if got := upstream.conns.Load(); got != n+1 {
		t.Errorf("%d connections were opened, want %d", got, n+1)
	}
	if active, idle := poolCounts(t, cm, req); active != n || idle != n {
		t.Errorf("the pool counts %d connections, %d idle; want the dead one replaced in its slot", active, idle)
	}
}

// TestRedialFailureFreesTheSlot asserts a re-dial that cannot connect gives its
// slot back: otherwise each one would shrink the pool for good.
func TestRedialFailureFreesTheSlot(t *testing.T) {
	upstream := newStaleUpstream(t, 0, false)
	cm, err := NewChannelManager(ChannelConfig{Scheme: "http", AllowPlaintext: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cm.Close() }()
	req := testReq(tee.Request{Method: "POST", Host: upstream.Listener.Addr().String(), Path: "/x", Body: []byte("{}")})
	upstream.pool(t, cm, req, 1)

	_ = upstream.Listener.Close()
	upstream.mu.Lock()
	for c := range upstream.open {
		_ = c.(*net.TCPConn).SetLinger(0)
		_ = c.Close()
	}
	upstream.mu.Unlock()
	time.Sleep(100 * time.Millisecond)

	_, err = cm.Do(context.Background(), req, nil)
	if failure := tee.ClassifyFailure(err, nil, nil); failure == nil || failure.Class != tee.FailureDial {
		t.Fatalf("with nothing to dial: %v", err)
	}
	if active, idle := poolCounts(t, cm, req); active != 0 || idle != 0 {
		t.Errorf("the pool still counts %d connections, %d idle", active, idle)
	}
}
