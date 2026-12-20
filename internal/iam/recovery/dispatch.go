package recovery

import (
	"context"
	"log"
	"sync"
	"time"
)

// jobTimeout bounds one background delivery (lookup, code, publish).
const jobTimeout = 15 * time.Second

// dispatcher runs public reset deliveries off the request path, so the
// answer time does not depend on whether the address has an account
// (docs/iam/10-account-recovery.md §4.1). The queue is bounded: under
// overload a delivery is dropped, never the request.
type dispatcher struct {
	ctx     context.Context
	jobs    chan func(context.Context)
	pending sync.WaitGroup
}

func newDispatcher(ctx context.Context, workers, queue int) *dispatcher {
	d := &dispatcher{ctx: ctx, jobs: make(chan func(context.Context), queue)}
	for i := 0; i < workers; i++ {
		go d.loop()
	}
	return d
}

func (d *dispatcher) loop() {
	for {
		select {
		case <-d.ctx.Done():
			return
		case job := <-d.jobs:
			d.run(job)
		}
	}
}

func (d *dispatcher) run(job func(context.Context)) {
	defer d.pending.Done()
	defer func() {
		// A failing delivery must never take the process down.
		if r := recover(); r != nil {
			log.Printf("recovery: delivery job panicked")
		}
	}()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(d.ctx), jobTimeout)
	defer cancel()
	job(ctx)
}

// submit enqueues job without blocking; false when the queue is full.
func (d *dispatcher) submit(job func(context.Context)) bool {
	d.pending.Add(1)
	select {
	case d.jobs <- job:
		return true
	default:
		d.pending.Done()
		return false
	}
}

// wait blocks until every submitted job has run (tests, graceful stop).
func (d *dispatcher) wait() { d.pending.Wait() }
