package credential

import (
	"bufio"
	"context"
	"crypto/sha1" // #nosec G505 -- the k-anonymity range protocol is defined over SHA-1.
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// BreachChecker reports whether a password appears in a breach corpus.
type BreachChecker interface {
	Breached(ctx context.Context, password string) (bool, error)
}

// RangeBreachChecker queries a k-anonymity range API (Pwned Passwords
// compatible). Only the first five hex characters of SHA-1 are sent.
type RangeBreachChecker struct {
	BaseURL string
	Client  *http.Client
}

// NewRangeBreachChecker validates baseURL and builds a checker.
func NewRangeBreachChecker(baseURL string, timeout time.Duration) (*RangeBreachChecker, error) {
	if !strings.HasPrefix(baseURL, "https://") && !strings.HasPrefix(baseURL, "http://") {
		return nil, errors.New("credential: breach range URL must be http(s)")
	}
	if !strings.HasSuffix(baseURL, "/") {
		baseURL += "/"
	}
	return &RangeBreachChecker{BaseURL: baseURL, Client: &http.Client{Timeout: timeout}}, nil
}

// Breached implements BreachChecker.
func (c *RangeBreachChecker) Breached(ctx context.Context, password string) (bool, error) {
	sum := sha1.Sum([]byte(password)) // #nosec G401 -- protocol requirement, not used for storage.
	digest := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix, suffix := digest[:5], digest[5:]
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+prefix, nil)
	if err != nil {
		return false, err
	}
	// Padding makes every response the same size class (privacy).
	request.Header.Set("Add-Padding", "true")
	request.Header.Set("User-Agent", "tikti-identity")
	response, err := c.Client.Do(request)
	if err != nil {
		return false, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return false, fmt.Errorf("credential: breach range status %d", response.StatusCode)
	}
	scanner := bufio.NewScanner(io.LimitReader(response.Body, 4<<20))
	for scanner.Scan() {
		hash, count, found := strings.Cut(strings.TrimSpace(scanner.Text()), ":")
		if found && strings.EqualFold(hash, suffix) && strings.TrimSpace(count) != "0" {
			return true, nil
		}
	}
	return false, scanner.Err()
}
