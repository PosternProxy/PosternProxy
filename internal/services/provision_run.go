package services

import (
	"errors"
	"sync"

	"github.com/posternproxy/posternproxy/internal/provisioner"
)

// ErrProvisioningInProgress is returned by ServerService.Create and Reprovision
// when a provisioning run for the same server is already active. Handlers
// should map this to HTTP 409 Conflict.
var ErrProvisioningInProgress = errors.New("provisioning already in progress for this server")

// maxRunLogLines caps the in-memory log buffer per provision run so a runaway
// install script cannot consume unbounded memory. The install scripts produce
// a few hundred lines in practice; this is generous.
const maxRunLogLines = 5000

// ProvisionRun tracks a single in-flight (or recently finished) provisioning
// attempt. It holds the accumulating log, the final result once available, and
// the list of SSE subscribers currently watching the run.
//
// All methods are safe for concurrent use.
type ProvisionRun struct {
	mu     sync.Mutex
	log    []string
	subs   []chan string
	done   bool
	result *provisioner.Result
}

// appendLine adds a line to the run's stored log and fans it out to active
// subscribers. A subscriber whose buffer is momentarily full (a briefly stalled
// client) has this line skipped rather than being closed: closing mid-run is
// indistinguishable from the run finishing and would strand the wizard on its
// last line. The full log is retained up to maxRunLogLines and replayed
// verbatim when the client reconnects to provision-log, so a transient stall
// only costs that one subscriber a few intermediate live lines, never the
// stream or its terminal status.
func (r *ProvisionRun) appendLine(line string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.log) < maxRunLogLines {
		r.log = append(r.log, line)
	}

	for _, sub := range r.subs {
		select {
		case sub <- line:
		default:
		}
	}
}

// finish marks the run complete, stores the result, and closes all subscriber
// channels so streaming handlers exit cleanly.
func (r *ProvisionRun) finish(res provisioner.Result) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.done = true
	r.result = &res
	for _, sub := range r.subs {
		close(sub)
	}
	r.subs = nil
}

// Subscribe returns a snapshot of the log so far plus a channel that receives
// any future lines. The channel is closed when the run finishes (or when the
// run is already done at subscribe time).
//
// Callers should range over the snapshot first, then range over the channel.
func (r *ProvisionRun) Subscribe() (history []string, live <-chan string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	history = append([]string(nil), r.log...)
	if r.done {
		ch := make(chan string)
		close(ch)
		return history, ch
	}
	ch := make(chan string, 256)
	r.subs = append(r.subs, ch)
	return history, ch
}

// Unsubscribe removes a live subscriber, typically when its SSE handler exits
// because the client disconnected. Without this, a client that repeatedly
// reconnects during a live run would leave dead channels in the broadcast list
// for the remainder of the run. It never closes the channel — finish owns
// closing — so it is safe to call even if the run finishes concurrently.
func (r *ProvisionRun) Unsubscribe(ch <-chan string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, sub := range r.subs {
		if (<-chan string)(sub) == ch {
			r.subs = append(r.subs[:i], r.subs[i+1:]...)
			return
		}
	}
}

// Done returns true if the run has finished.
func (r *ProvisionRun) Done() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.done
}

// Result returns the run's final Result and true if finished, or zero+false.
func (r *ProvisionRun) Result() (provisioner.Result, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.result == nil {
		return provisioner.Result{}, false
	}
	return *r.result, true
}
