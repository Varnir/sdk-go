package varnir

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// WatchOptions tunes WatchPendingApprovals.
type WatchOptions struct {
	// Interval between polls; zero means 15 s.
	Interval time.Duration
	// OnError receives every poll failure, and a panic raised by onPending
	// (as an error). Without it they are swallowed. Neither ends the watcher.
	OnError func(error)
}

// WatchPendingApprovals calls onPending for every pending treasury proposal
// this watcher has not reported yet, and returns a function that stops it.
//
// Polling, not a live subscription - deliberately: an approver is usually an
// automated process that can neither host a callback URL nor hold a
// connection open, and the identity stream is consensus state, so asking it
// is the one approach that always works. The rules, as the reference has
// them (NOT PINNED: no vector drives a timer):
//
//   - the first poll runs at once, on the call;
//   - each poll calls ListPendingApprovals and reports, in order, every id
//     not seen before - an id is reported at most once per watcher, even if
//     it disappears and comes back;
//   - the next poll is scheduled only after this one finishes, so a slow
//     read never stacks polls;
//   - stopping (or ctx ending) cancels the pending wait; a poll already in
//     flight finishes but reports nothing further.
//
// onPending runs on the watcher's own goroutine, one call at a time.
func (c *Client) WatchPendingApprovals(ctx context.Context, onPending func(PendingApproval), opts ...WatchOptions) (stop func()) {
	var options WatchOptions
	if len(opts) > 0 {
		options = opts[0]
	}
	interval := options.Interval
	if interval <= 0 {
		interval = 15 * time.Second
	}
	report := func(err error) {
		if options.OnError != nil {
			options.OnError(err)
		}
	}
	var stopped atomic.Bool
	done := make(chan struct{})
	var once sync.Once
	stop = func() {
		once.Do(func() {
			stopped.Store(true)
			close(done)
		})
	}

	seen := map[string]bool{}
	poll := func() {
		defer func() {
			if r := recover(); r != nil {
				report(fmt.Errorf("onPending panicked: %v", r))
			}
		}()
		approvals, err := c.ListPendingApprovals(ctx)
		if err != nil {
			report(err)
			return
		}
		for _, approval := range approvals {
			if stopped.Load() {
				return
			}
			if seen[approval.ID] {
				continue
			}
			seen[approval.ID] = true
			onPending(approval)
		}
	}

	go func() {
		for {
			poll()
			if stopped.Load() {
				return
			}
			timer := time.NewTimer(interval)
			select {
			case <-done:
				timer.Stop()
				return
			case <-ctx.Done():
				timer.Stop()
				stop()
				return
			case <-timer.C:
			}
		}
	}()
	return stop
}
