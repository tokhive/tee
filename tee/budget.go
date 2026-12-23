package tee

import (
	"errors"
	"fmt"
	"sync"
)

const (
	// DefaultBodyBudget is how many bytes of /v1/execute bodies one TEE process
	// holds at once unless the deployment says otherwise. An enclave has a fixed
	// amount of memory (4 GiB on the instance in production) and every body stays
	// in it for the whole exchange, so without a bound a few dozen large requests
	// would end the process, and with it every buyer's request in flight. 1 GiB
	// is 19 requests at MaxExecuteBody, and leaves the garbage collector room to
	// let the heap grow to twice what is live.
	DefaultBodyBudget = 1 << 30

	// budgetFreeBody is the largest body that is served without being counted.
	// Nearly every request is far below it, so a budget spent on large requests
	// never refuses ordinary traffic.
	budgetFreeBody = 1 << 20
)

// ErrBusy is the refusal of a request whose body the TEE has no memory for at
// the moment. Like ErrEpochRetired it is an error value so that a client need
// not parse a message, and like that refusal it is answered before the body is
// read: no sequence number was allocated, no credential was opened and no
// provider was reached, so the same job may be sent again.
var ErrBusy = errors.New("tee is holding as many request bytes as it may; retry later")

// BodyBudget bounds the /v1/execute bodies a process holds in memory at once.
//
// It belongs to the process, not to a Service: an epoch rotation replaces the
// Service while requests admitted by the previous one are still running, and
// they occupy the same memory. Every Service of a process therefore has to be
// built with the same budget. It is safe for concurrent use.
type BodyBudget struct {
	limit int64

	mu   sync.Mutex
	used int64
}

// NewBodyBudget returns a budget of limit bytes. A budget smaller than
// MaxExecuteBody is refused: the largest request the TEE accepts could then
// never be admitted, however idle the TEE was, and its sender would be told to
// retry for ever.
func NewBodyBudget(limit int64) (*BodyBudget, error) {
	if limit < MaxExecuteBody {
		return nil, fmt.Errorf("request body budget of %d bytes is below the %d bytes one request may take", limit, int64(MaxExecuteBody))
	}
	return &BodyBudget{limit: limit}, nil
}

// reserve takes the bytes a body may occupy, before any of it is read.
// declared is the request's Content-Length, or negative when it has none, in
// which case the body is counted as the largest one that would be accepted. ok
// is false when the budget cannot hold it. A nil budget admits everything.
func (b *BodyBudget) reserve(declared int64) (r *bodyReservation, ok bool) {
	if declared < 0 {
		declared = MaxExecuteBody
	}
	r = &bodyReservation{budget: b}
	if b == nil || declared <= budgetFreeBody {
		return r, true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if declared > b.limit-b.used {
		return nil, false
	}
	b.used += declared
	r.held = declared
	return r, true
}

// bodyReservation is one request's share of a BodyBudget. It belongs to the
// request's goroutine and is not safe for concurrent use.
type bodyReservation struct {
	budget *BodyBudget
	held   int64
}

// shrink gives back what a body turned out not to need once it was read. Only
// a request without a Content-Length reserves more than it uses.
func (r *bodyReservation) shrink(size int64) {
	if size <= budgetFreeBody {
		size = 0
	}
	if size < r.held {
		r.giveBack(r.held - size)
	}
}

// release ends the reservation.
func (r *bodyReservation) release() { r.giveBack(r.held) }

func (r *bodyReservation) giveBack(n int64) {
	if n == 0 {
		return
	}
	r.budget.mu.Lock()
	r.budget.used -= n
	r.budget.mu.Unlock()
	r.held -= n
}
