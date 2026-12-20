package notify

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type blockingPublisher struct {
	mu      sync.Mutex
	release chan struct{}
	seen    []string
	fail    bool
}

func (p *blockingPublisher) Publish(ctx context.Context, event Event) error {
	if p.release != nil {
		select {
		case <-p.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seen = append(p.seen, event.Type)
	if p.fail {
		return errors.New("down")
	}
	return nil
}

func TestDispatcherPublishesOffTheCallerAndDropsUnderOverload(t *testing.T) {
	publisher := &blockingPublisher{release: make(chan struct{})}
	d := NewDispatcher(t.Context(), publisher, 1, 1, time.Second)

	if !d.Submit(Event{Type: "first"}) {
		t.Fatal("the first event is accepted")
	}
	// The single worker holds "first"; one slot is free in the queue.
	deadline := time.Now().Add(time.Second)
	for !d.Submit(Event{Type: "second"}) {
		if time.Now().After(deadline) {
			t.Fatal("the queue slot never freed")
		}
		time.Sleep(time.Millisecond)
	}
	if d.Submit(Event{Type: "third"}) {
		t.Fatal("a full queue must drop the event without blocking the caller")
	}
	close(publisher.release)
	d.Wait()
	if len(publisher.seen) != 2 || publisher.seen[0] != "first" || publisher.seen[1] != "second" {
		t.Fatalf("published: %v", publisher.seen)
	}
}

func TestDispatcherSurvivesFailuresAndHasNoNilPath(t *testing.T) {
	publisher := &blockingPublisher{fail: true}
	d := NewDispatcher(t.Context(), publisher, 0, 0, 0)
	if !d.Submit(Event{Type: "x"}) {
		t.Fatal("accepted")
	}
	d.Wait()
	if len(publisher.seen) != 1 {
		t.Fatalf("a failed publication is attempted once: %v", publisher.seen)
	}
	var none *Dispatcher
	if none.Submit(Event{Type: "x"}) {
		t.Fatal("a nil dispatcher accepts nothing")
	}
	none.Wait()
}
