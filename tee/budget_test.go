package tee

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"
)

func newTestBudget(t *testing.T, limit int64) *BodyBudget {
	t.Helper()
	budget, err := NewBodyBudget(limit)
	if err != nil {
		t.Fatalf("new budget: %v", err)
	}
	return budget
}

func (b *BodyBudget) inUse() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

func TestNewBodyBudgetRefusesOneThatCannotHoldARequest(t *testing.T) {
	if _, err := NewBodyBudget(MinBodyBudget - 1); err == nil {
		t.Fatal("a budget the largest request can never fit was accepted")
	}
	budget := newTestBudget(t, MinBodyBudget)
	for range smallBodyShare / smallBody {
		if _, ok := budget.reserve(smallBody); !ok {
			t.Fatal("an idle budget refused a small request")
		}
	}
	if _, ok := budget.reserve(MaxExecuteBody); !ok {
		t.Fatal("small requests within their share kept the largest request out")
	}
}

func TestBodyBudgetReservations(t *testing.T) {
	const mib = 1 << 20
	budget := newTestBudget(t, 100*mib+smallBodyShare)

	first, ok := budget.reserve(60 * mib)
	if !ok || budget.inUse() != 60*mib {
		t.Fatalf("first reservation: ok=%v, used=%d", ok, budget.inUse())
	}
	if _, ok := budget.reserve(40*mib + 1); ok {
		t.Fatal("a large body was let into the share of the small ones")
	}
	second, ok := budget.reserve(40 * mib)
	if !ok {
		t.Fatal("a reservation that exactly fills the large bodies' part was refused")
	}
	second.release()
	second.release() // releasing twice must not give back twice
	if budget.inUse() != 60*mib {
		t.Fatalf("used = %d after releasing the second, want 60 MiB", budget.inUse())
	}

	// Without a length the largest body is assumed until the real one is known.
	first.release()
	unknown, ok := budget.reserve(-1)
	if !ok || budget.inUse() != MaxExecuteBody {
		t.Fatalf("unknown length: ok=%v, used=%d, want %d", ok, budget.inUse(), MaxExecuteBody)
	}
	unknown.shrink(5 * mib)
	if budget.inUse() != 5*mib || budget.large != 5*mib {
		t.Fatalf("used = %d, large = %d after reading 5 MiB", budget.inUse(), budget.large)
	}
	// One that turns out small stays counted, but as a small one.
	unknown.shrink(10)
	if budget.inUse() != 10 || budget.large != 0 {
		t.Fatalf("used = %d, large = %d after a body of 10 bytes", budget.inUse(), budget.large)
	}
	unknown.release()
	if budget.inUse() != 0 {
		t.Fatalf("used = %d at the end, want 0", budget.inUse())
	}
}

// TestBodyBudgetBoundsSmallBodies pins both halves of how small bodies are
// treated: large ones cannot keep them out, and yet their sum is bounded.
func TestBodyBudgetBoundsSmallBodies(t *testing.T) {
	budget := newTestBudget(t, MinBodyBudget)
	large, ok := budget.reserve(MaxExecuteBody)
	if !ok {
		t.Fatal("an idle budget refused the largest request")
	}
	admit := func() (n int64) {
		for {
			if _, ok := budget.reserve(smallBody); !ok {
				return n
			}
			n++
		}
	}
	if n := admit(); n != smallBodyShare/smallBody {
		t.Fatalf("%d small bodies fit beside large ones, want %d", n, smallBodyShare/smallBody)
	}
	// Room the large ones do not use is open to small ones, up to the limit.
	large.release()
	if n := admit(); n != MaxExecuteBody/smallBody {
		t.Fatalf("%d more small bodies fit once the large one is gone, want %d", n, MaxExecuteBody/smallBody)
	}
	if budget.inUse() != MinBodyBudget {
		t.Fatalf("used = %d, want the whole budget of %d", budget.inUse(), int64(MinBodyBudget))
	}
}

func TestBodyBudgetIsSafeForConcurrentUse(t *testing.T) {
	budget := newTestBudget(t, MinBodyBudget)
	var wg sync.WaitGroup
	for i := range 32 {
		size := int64(10 << 20)
		if i%2 == 0 {
			size = smallBody
		}
		wg.Go(func() {
			for range 200 {
				if r, ok := budget.reserve(size); ok {
					if used := budget.inUse(); used > MinBodyBudget {
						t.Errorf("used %d bytes of a %d byte budget", used, int64(MinBodyBudget))
					}
					r.release()
				}
			}
		})
	}
	wg.Wait()
	if budget.inUse() != 0 || budget.large != 0 {
		t.Fatalf("used = %d, large = %d at the end, want 0", budget.inUse(), budget.large)
	}
}

// TestReadBoundedHoldsOnlyTheBody pins what makes the budget mean memory: a
// body with a declared length is read into one buffer of about that size. A
// buffer that doubled to find EOF would hold twice what was reserved for it.
func TestReadBoundedHoldsOnlyTheBody(t *testing.T) {
	body := make([]byte, 5<<20)
	got, err := readBounded(io.MultiReader(bytes.NewReader(body)), int64(len(body)), MaxExecuteBody)
	if err != nil || len(got) != len(body) {
		t.Fatalf("read %d bytes, err %v", len(got), err)
	}
	if spare := cap(got) - len(got); spare > bytes.MinRead {
		t.Fatalf("a %d byte body is held in a %d byte buffer", len(got), cap(got))
	}
}

// heldTransport keeps every exchange open until it is let go or its request is
// cancelled, so that a test can fill the budget.
type heldTransport struct {
	entered chan struct{}
	letGo   chan struct{}
}

func (h *heldTransport) Do(ctx context.Context, _ Request, _ func([]byte) error, _ ...StartFunc) (Response, error) {
	h.entered <- struct{}{}
	select {
	case <-h.letGo:
		return Response{StatusCode: 200}, nil
	case <-ctx.Done():
		return Response{}, ctx.Err()
	}
}

// TestServeExecuteRefusesWhatTheBudgetCannotHold drives the endpoint over real
// connections, because that is where an early answer to a large upload can go
// wrong: the refusal is written while the caller is still sending, and it has
// to reach the caller as a 503 rather than as a broken connection.
func TestServeExecuteRefusesWhatTheBudgetCannotHold(t *testing.T) {
	for _, protocol := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(protocol, func(t *testing.T) {
			budget := newTestBudget(t, MinBodyBudget)
			held := &heldTransport{entered: make(chan struct{}, 4), letGo: make(chan struct{})}
			env := newTestEnv(t, func(c *Config) {
				c.BodyBudget = budget
				c.Transport = held
				c.Policy.Limits.MaxBodyBytes = MaxExecuteBody
			})
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Proto != protocol {
					t.Errorf("served over %s", r.Proto)
				}
				ServeExecute(env.service, w, r)
			}))
			server.EnableHTTP2 = protocol == "HTTP/2.0"
			server.StartTLS()
			defer server.Close()

			encode := func(size int) []byte {
				payload := bytes.Repeat([]byte("x"), size)
				enc, err := ExecuteRequest{Spec: env.spec(t, payload), Body: payload}.EncodeCanonical()
				if err != nil {
					t.Fatalf("encode: %v", err)
				}
				return enc
			}
			large, small := encode(30<<20), encode(1000)

			// send posts a request and reports its status and marker once the
			// answer is over.
			type answer struct {
				status int
				busy   string
				err    error
			}
			send := func(ctx context.Context, body io.Reader) answer {
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL, body)
				if err != nil {
					return answer{err: err}
				}
				resp, err := server.Client().Do(req)
				if err != nil {
					return answer{err: err}
				}
				defer resp.Body.Close()
				_, err = io.Copy(io.Discard, resp.Body)
				return answer{resp.StatusCode, resp.Header.Get(BusyHeader), err}
			}
			background := func(ctx context.Context, body []byte) chan answer {
				done := make(chan answer, 1)
				go func() { done <- send(ctx, bytes.NewReader(body)) }()
				select {
				case <-held.entered:
				case got := <-done:
					t.Fatalf("the request ended before it reached the provider: %+v", got)
				case <-time.After(20 * time.Second):
					t.Fatal("the request never reached the provider")
				}
				return done
			}
			drained := func(want int64) {
				t.Helper()
				for deadline := time.Now().Add(10 * time.Second); budget.inUse() != want; time.Sleep(time.Millisecond) {
					if time.Now().After(deadline) {
						t.Fatalf("budget still holds %d bytes, want %d", budget.inUse(), want)
					}
				}
			}

			first := background(t.Context(), large)
			drained(int64(len(large)))

			for range 5 {
				if got := send(t.Context(), bytes.NewReader(large)); got.err != nil || got.status != http.StatusServiceUnavailable || got.busy != "1" {
					t.Fatalf("large request on a full budget: %+v, want a marked 503", got)
				}
			}
			// Too large is final, so it must not be reported as busy.
			if got := send(t.Context(), bytes.NewReader(make([]byte, MaxExecuteBody+1))); got.err != nil || got.status != http.StatusRequestEntityTooLarge || got.busy != "" {
				t.Fatalf("oversize request on a full budget: %+v, want 413", got)
			}
			if len(held.entered) != 0 {
				t.Fatal("a refused request reached the provider")
			}

			// A small request is served as if nothing were going on.
			second := background(t.Context(), small)
			close(held.letGo)
			for _, done := range []chan answer{first, second} {
				if got := <-done; got.err != nil || got.status != http.StatusOK {
					t.Fatalf("admitted request: %+v", got)
				}
			}
			drained(0)

			// A caller that goes away gives its share back too.
			held.letGo = make(chan struct{})
			ctx, cancel := context.WithCancel(t.Context())
			abandoned := background(ctx, large)
			drained(int64(len(large)))
			cancel()
			<-abandoned
			drained(0)

			// So does a body without a length that is refused for its content.
			if got := send(t.Context(), io.MultiReader(bytes.NewReader(make([]byte, 2<<20)))); got.err != nil || got.status != http.StatusBadRequest {
				t.Fatalf("malformed request without a length: %+v, want 400", got)
			}
			drained(0)
		})
	}
}

// floodTransport answers with more than any buffer between the TEE and its
// caller holds, and records what stopped it.
type floodTransport struct {
	stopped chan error
}

func (f *floodTransport) Do(ctx context.Context, _ Request, onChunk func([]byte) error, onStart ...StartFunc) (Response, error) {
	resp := Response{StatusCode: 200}
	onStart[0](resp)
	chunk := bytes.Repeat([]byte("y"), 64<<10)
	for {
		if err := onChunk(chunk); err != nil {
			f.stopped <- err
			return resp, err
		}
	}
}

// TestServeExecuteLetsGoOfACallerThatStopsReading covers the caller that keeps
// its connection and reads nothing. The write it blocks is out of reach of any
// context, so without a deadline of its own the exchange would hold its share of
// the budget for as long as the connection lived. A caller that is only slow has
// to be served to the end.
func TestServeExecuteLetsGoOfACallerThatStopsReading(t *testing.T) {
	for _, protocol := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(protocol, func(t *testing.T) {
			const answer = 24 << 20
			budget := newTestBudget(t, MinBodyBudget)
			flood := &floodTransport{stopped: make(chan error, 1)}
			env := newTestEnv(t, func(c *Config) {
				c.BodyBudget = budget
				c.Transport = flood
				c.Policy.Limits.MaxBodyBytes = MaxExecuteBody
				c.Policy.Limits.MaxResponseBytes = answer
			})
			env.service.writeTimeout = time.Second
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ServeExecute(env.service, w, r)
			}))
			server.EnableHTTP2 = protocol == "HTTP/2.0"
			server.StartTLS()
			defer server.Close()

			post := func() *http.Response {
				payload := bytes.Repeat([]byte("x"), 5<<20)
				spec := env.spec(t, payload)
				spec.MaxResponseBytes = answer
				enc, err := ExecuteRequest{Spec: spec, Body: payload}.EncodeCanonical()
				if err != nil {
					t.Fatalf("encode: %v", err)
				}
				resp, err := server.Client().Post(server.URL, ExecuteContentType, bytes.NewReader(enc))
				if err != nil {
					t.Fatalf("post: %v", err)
				}
				if resp.Proto != protocol || resp.StatusCode != http.StatusOK {
					t.Fatalf("answered %s over %s", resp.Status, resp.Proto)
				}
				return resp
			}

			// Reading in steps for longer than the deadline, never pausing for
			// that long: the answer reaches its cap and the receipt arrives.
			slow := post()
			var tail []byte
			for {
				part := make([]byte, 4<<20)
				n, err := io.ReadFull(slow.Body, part)
				tail = append(tail, part[:n]...)
				tail = tail[max(0, len(tail)-(64<<10)):]
				if err != nil {
					break
				}
				time.Sleep(300 * time.Millisecond)
			}
			slow.Body.Close()
			if !bytes.Contains(tail, []byte("event: "+EventReceipt)) {
				t.Fatal("a slow caller did not get the receipt")
			}
			if err := <-flood.stopped; !errors.Is(err, ErrResponseBodyTooLarge) {
				t.Fatalf("a slow caller's exchange ended with %v, want the response cap", err)
			}

			stalled := post()
			defer stalled.Body.Close()
			select {
			case err := <-flood.stopped:
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("the exchange ended with %v, want an expired write", err)
				}
			case <-time.After(15 * time.Second):
				t.Fatal("a caller that reads nothing still holds the exchange")
			}
			for deadline := time.Now().Add(5 * time.Second); budget.inUse() != 0; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("budget still holds %d bytes", budget.inUse())
				}
			}
		})
	}
}
