// Package audit defines the identity audit contract shared by IAM features.
//
// Features depend only on the Sink interface (dependency inversion); concrete
// sinks live next to it and are selected by the composition root.
package audit

import (
	"context"
	"encoding/json"
	"log"
	"time"
)

// Outcome values are deliberately closed so downstream SIEM rules stay stable.
const (
	OutcomeSuccess = "success"
	OutcomeDenied  = "denied"
	OutcomeError   = "error"
)

// Event is a single, self-describing audit record. Fields never carry secrets,
// credentials or raw tokens; Target and Actor are stable identifiers.
type Event struct {
	Time     time.Time         `json:"time"`
	Action   string            `json:"action"`
	Outcome  string            `json:"outcome"`
	TenantID string            `json:"tenantId,omitempty"`
	Actor    string            `json:"actor,omitempty"`
	Target   string            `json:"target,omitempty"`
	SourceIP string            `json:"sourceIp,omitempty"`
	Reason   string            `json:"reason,omitempty"`
	Details  map[string]string `json:"details,omitempty"`
}

// Sink persists or forwards audit events.
type Sink interface {
	Record(ctx context.Context, event Event) error
}

// SinkFunc adapts a function to Sink.
type SinkFunc func(context.Context, Event) error

// Record implements Sink.
func (f SinkFunc) Record(ctx context.Context, event Event) error { return f(ctx, event) }

// Discard drops every event. It is intended for tests and disabled features.
var Discard Sink = SinkFunc(func(context.Context, Event) error { return nil })

// LogSink writes one JSON line per event to the standard logger.
type LogSink struct{ Logger *log.Logger }

// Record implements Sink.
func (s LogSink) Record(_ context.Context, event Event) error {
	if event.Time.IsZero() {
		event.Time = time.Now().UTC()
	}
	raw, err := json.Marshal(event)
	if err != nil {
		return err
	}
	logger := s.Logger
	if logger == nil {
		logger = log.Default()
	}
	logger.Printf("audit %s", raw)
	return nil
}
