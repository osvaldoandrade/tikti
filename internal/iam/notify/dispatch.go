package notify

import (
	"context"
	"log"
	"sync"
	"time"
)

// Dispatcher publishes events off the request path with a bounded queue and
// a fixed number of workers, so the caller's response time does not depend
// on whether an event was published. Under overload an event is dropped,
// never the request.
type Dispatcher struct {
	ctx       context.Context
	publisher Publisher
	timeout   time.Duration
	events    chan Event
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
	d := &Dispatcher{ctx: ctx, publisher: publisher, timeout: timeout, events: make(chan Event, queue)}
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
		case event := <-d.events:
			d.publish(event)
		}
	}
}

func (d *Dispatcher) publish(event Event) {
	defer d.pending.Done()
	defer func() {
		// A failing delivery must never take the process down.
		if r := recover(); r != nil {
			log.Printf("notify: publication of %s panicked", event.Type)
		}
	}()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(d.ctx), d.timeout)
	defer cancel()
	if err := d.publisher.Publish(ctx, event); err != nil {
		// The event may carry a code: log its type only.
		log.Printf("notify: %s not delivered", event.Type)
	}
}

// Submit enqueues event without blocking; false when the queue is full.
func (d *Dispatcher) Submit(event Event) bool {
	if d == nil || d.publisher == nil {
		return false
	}
	d.pending.Add(1)
	select {
	case d.events <- event:
		return true
	default:
		d.pending.Done()
		return false
	}
}

// Wait blocks until every accepted event has been handled (tests, graceful
// stop while the workers run).
func (d *Dispatcher) Wait() {
	if d != nil {
		d.pending.Wait()
	}
}
