package communications

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/osvaldoandrade/tikti/internal/codeqbinding"
)

const (
	maxRequestBytes  = 8 << 10
	maxResponseBytes = 16 << 10
	maxAssertion     = 16 << 10
)

var (
	// ErrAuthorityUnavailable covers a local refusal, transport failure,
	// timeout and any non-200 status. No retry is attempted.
	ErrAuthorityUnavailable = errors.New("communications authority unavailable")
	// ErrAuthorityInvalidResponse covers a 200 that does not match the
	// contract exactly.
	ErrAuthorityInvalidResponse = errors.New("communications authority response invalid")
	errInvalidClient            = errors.New("invalid communications authority client configuration")
)

// AuthorityError carries the closed failure class (the codeqbinding Failure*
// values) and the HTTP status (0 when no response was received). It never
// carries a response body.
type AuthorityError struct {
	Class  string
	Status int
	err    error
}

func (e *AuthorityError) Error() string { return e.err.Error() + " (" + e.Class + ")" }

func (e *AuthorityError) Unwrap() error { return e.err }

func failure(class string, status int, err error) error {
	return &AuthorityError{Class: class, Status: status, err: err}
}

// ClassifyFailure returns the closed failure class and HTTP status of err.
func ClassifyFailure(err error) (string, int) {
	var classified *AuthorityError
	if errors.As(err, &classified) {
		return classified.Class, classified.Status
	}
	if errors.Is(err, ErrAuthorityInvalidResponse) {
		return codeqbinding.FailureInvalid, 0
	}
	return codeqbinding.FailureTransport, 0
}

// BindingAuthority is authority A. Implementations read current state on every
// call; nothing here caches a decision.
type BindingAuthority interface {
	AuthorizeBinding(ctx context.Context, request BindingRequest, serviceAssertion string) (BindingDecision, error)
}

// GrantAuthority is authority B. Implementations read current state on every
// call; nothing here caches a decision.
type GrantAuthority interface {
	AuthorizeGrant(ctx context.Context, request GrantRequest, serviceAssertion string) (GrantDecision, error)
}

// ValidAuthorityURL accepts exactly HTTPS, or in-cluster HTTP to
// <svc>.<ns>.svc.cluster.local with an explicit port, with the exact path and
// no credentials, query or fragment.
func ValidAuthorityURL(raw, path string) bool {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Opaque != "" || parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery ||
		parsed.Fragment != "" || parsed.RawFragment != "" || parsed.Hostname() == "" || parsed.EscapedPath() != path {
		return false
	}
	switch parsed.Scheme {
	case "https":
		return true
	case "http":
		port, err := strconv.Atoi(parsed.Port())
		return err == nil && port >= 1 && port <= 65535 && clusterLocalService(parsed.Hostname())
	default:
		return false
	}
}

func clusterLocalService(host string) bool {
	labels := strings.Split(host, ".")
	if len(labels) != 5 || labels[2] != "svc" || labels[3] != "cluster" || labels[4] != "local" {
		return false
	}
	return codeqbinding.ValidTopicName(labels[0]) && codeqbinding.ValidTopicName(labels[1])
}

// Client calls one Communications authority endpoint. It never follows
// redirects, never uses a proxy and never retries.
type Client struct {
	endpoint string
	http     *http.Client
}

func newClient(endpoint, path string, timeout time.Duration) (*Client, error) {
	if !ValidAuthorityURL(endpoint, path) || timeout <= 0 || timeout > 10*time.Second {
		return nil, errInvalidClient
	}
	return &Client{endpoint: endpoint, http: &http.Client{
		Timeout:       timeout,
		Transport:     &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// BindingClient is the authority A client.
type BindingClient struct{ *Client }

// NewBindingClient builds the authority A client.
func NewBindingClient(endpoint string, timeout time.Duration) (*BindingClient, error) {
	client, err := newClient(endpoint, BindingAuthorityPath, timeout)
	if err != nil {
		return nil, err
	}
	return &BindingClient{client}, nil
}

// AuthorizeBinding sends one authority A request and validates the answer.
func (c *BindingClient) AuthorizeBinding(ctx context.Context, request BindingRequest, assertion string) (BindingDecision, error) {
	if c == nil || c.Client == nil || !ValidBindingRequest(request) {
		return BindingDecision{}, failure(codeqbinding.FailureLocal, 0, ErrAuthorityUnavailable)
	}
	raw, status, err := c.post(ctx, request, assertion)
	if err != nil {
		return BindingDecision{}, err
	}
	var decision BindingDecision
	if decodeStrict(raw, &decision) != nil || !ValidBindingDecision(request, decision) {
		return BindingDecision{}, failure(codeqbinding.FailureInvalid, status, ErrAuthorityInvalidResponse)
	}
	return decision, nil
}

// GrantClient is the authority B client.
type GrantClient struct{ *Client }

// NewGrantClient builds the authority B client.
func NewGrantClient(endpoint string, timeout time.Duration) (*GrantClient, error) {
	client, err := newClient(endpoint, GrantAuthorityPath, timeout)
	if err != nil {
		return nil, err
	}
	return &GrantClient{client}, nil
}

// AuthorizeGrant sends one authority B request and validates the answer.
func (c *GrantClient) AuthorizeGrant(ctx context.Context, request GrantRequest, assertion string) (GrantDecision, error) {
	if c == nil || c.Client == nil || !ValidGrantRequest(request) {
		return GrantDecision{}, failure(codeqbinding.FailureLocal, 0, ErrAuthorityUnavailable)
	}
	raw, status, err := c.post(ctx, request, assertion)
	if err != nil {
		return GrantDecision{}, err
	}
	var decision GrantDecision
	if decodeStrict(raw, &decision) != nil || !ValidGrantDecision(request, decision) {
		return GrantDecision{}, failure(codeqbinding.FailureInvalid, status, ErrAuthorityInvalidResponse)
	}
	return decision, nil
}

func (c *Client) post(ctx context.Context, request any, assertion string) ([]byte, int, error) {
	if c.http == nil || assertion == "" || len(assertion) > maxAssertion {
		return nil, 0, failure(codeqbinding.FailureLocal, 0, ErrAuthorityUnavailable)
	}
	body, err := json.Marshal(request)
	if err != nil || len(body) > maxRequestBytes {
		return nil, 0, failure(codeqbinding.FailureLocal, 0, ErrAuthorityUnavailable)
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, 0, failure(codeqbinding.FailureLocal, 0, ErrAuthorityUnavailable)
	}
	httpRequest.Header.Set("Authorization", "Bearer "+assertion)
	httpRequest.Header.Set("Content-Type", "application/json")
	httpRequest.Header.Set("Accept", "application/json")
	httpRequest.Header.Set("Cache-Control", "no-store")
	response, err := c.http.Do(httpRequest)
	if err != nil {
		return nil, 0, failure(codeqbinding.FailureTransport, 0, ErrAuthorityUnavailable)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxResponseBytes))
		return nil, response.StatusCode, statusFailure(response.StatusCode)
	}
	mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if mediaErr != nil || mediaType != "application/json" ||
		!hasDirective(response.Header.Values("Cache-Control"), "no-store") ||
		!hasDirective(response.Header.Values("Pragma"), "no-cache") {
		return nil, response.StatusCode, failure(codeqbinding.FailureInvalid, response.StatusCode, ErrAuthorityInvalidResponse)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return nil, response.StatusCode, failure(codeqbinding.FailureTransport, response.StatusCode, ErrAuthorityUnavailable)
	}
	if len(raw) == 0 || len(raw) > maxResponseBytes {
		return nil, response.StatusCode, failure(codeqbinding.FailureInvalid, response.StatusCode, ErrAuthorityInvalidResponse)
	}
	return raw, response.StatusCode, nil
}

func statusFailure(status int) error {
	switch status {
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return failure(codeqbinding.FailureThrottled, status, ErrAuthorityUnavailable)
	case http.StatusUnauthorized, http.StatusForbidden:
		return failure(codeqbinding.FailureRejected, status, ErrAuthorityUnavailable)
	default:
		return failure(codeqbinding.FailureStatus, status, ErrAuthorityUnavailable)
	}
}

func hasDirective(values []string, expected string) bool {
	for _, value := range values {
		for _, directive := range strings.Split(value, ",") {
			name := strings.TrimSpace(strings.SplitN(directive, "=", 2)[0])
			if strings.EqualFold(name, expected) {
				return true
			}
		}
	}
	return false
}
