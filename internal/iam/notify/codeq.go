package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/osvaldoandrade/tikti/pkg/config"
)

// ProducerSubject is the sub claim of the producer tokens Tikti mints for
// itself.
const ProducerSubject = "tikti:identity-notifications"

// TokenMinter signs a short-lived producer token. The composition root binds
// it to the installation RS256 key so CodeQ validates it through the JWKS it
// already trusts.
type TokenMinter interface {
	MintProducerToken(ctx context.Context, audience, tenantID, subject string, ttl time.Duration) (string, error)
}

// CodeQOptions configures the CodeQ adapter.
type CodeQOptions struct {
	Endpoint string // exactly …/v1/codeq/tasks
	Audience string
	TenantID string
	Command  string
	Timeout  time.Duration
	TokenTTL time.Duration
}

// CodeQPublisher creates one CodeQ task per event, idempotent on EventID.
type CodeQPublisher struct {
	options CodeQOptions
	minter  TokenMinter
	client  *http.Client
}

// NewCodeQPublisher validates the options. client may be nil.
func NewCodeQPublisher(options CodeQOptions, minter TokenMinter, client *http.Client) (*CodeQPublisher, error) {
	if err := ValidateCodeQEndpoint(options.Endpoint); err != nil {
		return nil, err
	}
	if minter == nil || options.Audience == "" || options.TenantID == "" || options.Command == "" || options.Timeout <= 0 || options.TokenTTL <= 0 {
		return nil, errors.New("notify: codeq publisher requires audience, tenant, command, timeout, token ttl and a minter")
	}
	if client == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		if strings.HasPrefix(options.Endpoint, "http://") {
			// The plain in-cluster hop carries the producer token and reset
			// links: never route it through an environment proxy.
			transport.Proxy = nil
		}
		client = &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return &CodeQPublisher{options: options, minter: minter, client: client}, nil
}

// ValidateCodeQEndpoint applies config.ValidCodeQEndpoint: https, or http only
// to loopback or an in-cluster service, with path exactly /v1/codeq/tasks.
func ValidateCodeQEndpoint(raw string) error {
	if !config.ValidCodeQEndpoint(raw) {
		return errors.New("notify: codeq endpoint must be https (http only for loopback or *.svc cluster hosts) ending in /v1/codeq/tasks")
	}
	return nil
}

type createTask struct {
	Command        string `json:"command"`
	Payload        Event  `json:"payload"`
	IdempotencyKey string `json:"idempotencyKey"`
}

// Publish implements Publisher.
func (p *CodeQPublisher) Publish(ctx context.Context, event Event) error {
	if event.EventID == "" || event.Type == "" || strings.Contains(event.EventID, "\x00") {
		return errors.New("notify: event id and type are required")
	}
	ctx, cancel := context.WithTimeout(ctx, p.options.Timeout)
	defer cancel()
	token, err := p.minter.MintProducerToken(ctx, p.options.Audience, p.options.TenantID, ProducerSubject, p.options.TokenTTL)
	if err != nil {
		return fmt.Errorf("%w: producer token", ErrUnavailable)
	}
	body, err := json.Marshal(createTask{Command: p.options.Command, Payload: event, IdempotencyKey: event.EventID})
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.options.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := p.client.Do(request)
	if err != nil {
		return fmt.Errorf("%w: transport", ErrUnavailable)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	// 202 creates the task; 200 replays an idempotent duplicate.
	if response.StatusCode != http.StatusAccepted && response.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: status %d", ErrUnavailable, response.StatusCode)
	}
	return nil
}
