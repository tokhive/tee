package tee

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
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
	if _, err := NewBodyBudget(MaxExecuteBody - 1); err == nil {
		t.Fatal("a budget the largest request can never fit was accepted")
	}
	budget := newTestBudget(t, MaxExecuteBody)
	if _, ok := budget.reserve(MaxExecuteBody); !ok {
		t.Fatal("an idle budget refused the largest request")
	}
}

func TestBodyBudgetReservations(t *testing.T) {
	const mib = 1 << 20
	budget := newTestBudget(t, 100*mib)

	first, ok := budget.reserve(60 * mib)
	if !ok || budget.inUse() != 60*mib {
		t.Fatalf("first reservation: ok=%v, used=%d", ok, budget.inUse())
	}
	if _, ok := budget.reserve(40*mib + 1); ok {
		t.Fatal("a reservation past the limit was granted")
	}
	second, ok := budget.reserve(40 * mib)
	if !ok {
		t.Fatal("a reservation that exactly fills the budget was refused")
	}

	// A full budget still serves small bodies, and does not count them.
	small, ok := budget.reserve(budgetFreeBody)
	if !ok || budget.inUse() != 100*mib {
		t.Fatalf("small body on a full budget: ok=%v, used=%d", ok, budget.inUse())
	}
	small.shrink(budgetFreeBody)
	small.release()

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
	if budget.inUse() != 5*mib {
		t.Fatalf("used = %d after reading 5 MiB", budget.inUse())
	}
	unknown.shrink(10)
	if budget.inUse() != 0 {
		t.Fatalf("used = %d after a body too small to count", budget.inUse())
	}
	unknown.release()
	if budget.inUse() != 0 {
		t.Fatalf("used = %d at the end, want 0", budget.inUse())
	}
}

func TestBodyBudgetIsSafeForConcurrentUse(t *testing.T) {
	const size = 10 << 20
	budget := newTestBudget(t, MaxExecuteBody)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			for range 200 {
				if r, ok := budget.reserve(size); ok {
					if used := budget.inUse(); used > MaxExecuteBody {
						t.Errorf("used %d bytes of a %d byte budget", used, MaxExecuteBody)
					}
					r.release()
				}
			}
		})
	}
	wg.Wait()
	if budget.inUse() != 0 {
		t.Fatalf("used = %d at the end, want 0", budget.inUse())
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
			budget := newTestBudget(t, MaxExecuteBody)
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
