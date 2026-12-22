package notify

import (
	"context"
	"log"
	"sync"
	"time"
)

// Dispatcher runs jobs, such as event publications, off the request path
// with a bounded queue and a fixed number of workers, so the caller's
// response time does not depend on what the job does. Under overload a job
// is dropped, never the request.
type Dispatcher struct {
	ctx       context.Context
	publisher Publisher
	timeout   time.Duration
	jobs      chan func(context.Context)
	pending   sync.WaitGroup
}

// NewDispatcher starts workers that publish through publisher until ctx
// ends. Each publication gets its own timeout, detached from the request.
func NewDispatcher(ctx context.Context, publisher Publisher, workers, queue int, timeout time.Duration) *Dispatcher {
	if workers < 1 {
		workers = 1
	}
	if queue < 1 {
		queue = 1
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	d := &Dispatcher{ctx: ctx, publisher: publisher, timeout: timeout, jobs: make(chan func(context.Context), queue)}
	for i := 0; i < workers; i++ {
		go d.loop()
	}
	return d
}

func (d *Dispatcher) loop() {
	for {
		select {
		case <-d.ctx.Done():
			return
		case job := <-d.jobs:
			d.run(job)
		}
	}
}

func (d *Dispatcher) run(job func(context.Context)) {
	defer d.pending.Done()
	defer func() {
		// A failing job must never take the process down; its payload may
		// carry a code, so nothing of it is logged.
		if r := recover(); r != nil {
			log.Printf("notify: background job panicked")
		}
	}()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(d.ctx), d.timeout)
	defer cancel()
	job(ctx)
}

// Go enqueues job without blocking; false when the queue is full. The job
// gets its own timeout, detached from the request.
func (d *Dispatcher) Go(job func(context.Context)) bool {
	if d == nil || job == nil {
		return false
	}
	d.pending.Add(1)
	select {
	case d.jobs <- job:
		return true
	default:
		d.pending.Done()
		log.Printf("notify: queue full, job dropped")
		return false
	}
}

// Submit enqueues the publication of event without blocking; false when the
// queue is full.
func (d *Dispatcher) Submit(event Event) bool {
	if d == nil || d.publisher == nil {
		return false
	}
	return d.Go(func(ctx context.Context) {
		if err := d.publisher.Publish(ctx, event); err != nil {
			// The event may carry a code: log its type only.
			log.Printf("notify: %s not delivered", event.Type)
		}
	})
}

// Wait blocks until every accepted event has been handled (tests, graceful
// stop while the workers run).
func (d *Dispatcher) Wait() {
	if d != nil {
		d.pending.Wait()
	}
}
