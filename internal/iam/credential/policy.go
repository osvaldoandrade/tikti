package credential

import (
	"context"
	"log"
	"strings"
	"unicode/utf8"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/internal/utils"
)

const (
	maxPasswordBytes  = 72 // bcrypt limit
	minDistinctRunes  = 5
	minContextLength  = 4
	serviceIdentifier = "tikti"
)

// Rule is one step of the policy pipeline. New rules are added without
// touching existing ones (OCP).
type Rule func(ctx context.Context, subject services.PasswordSubject, candidate string) error

// PolicyOptions configures NewPolicy.
type PolicyOptions struct {
	MinLength   int
	HistorySize int
	Blocklist   Blocklist
	History     HistoryStore
	Breach      BreachChecker
	FailClosed  bool
	Audit       audit.Sink
}

// Policy implements services.PasswordPolicy.
type Policy struct {
	rules   []Rule
	history HistoryStore
	keep    int
	audit   audit.Sink
}

var _ services.PasswordPolicy = (*Policy)(nil)

// NewPolicy assembles the default rule pipeline.
func NewPolicy(options PolicyOptions) *Policy {
	if options.MinLength < 12 {
		options.MinLength = 12
	}
	if options.Audit == nil {
		options.Audit = audit.Discard
	}
	policy := &Policy{history: options.History, keep: options.HistorySize, audit: options.Audit}
	policy.rules = append(policy.rules,
		lengthRule(options.MinLength),
		lowEntropyRule,
		contextRule,
	)
	if options.Blocklist != nil {
		policy.rules = append(policy.rules, blocklistRule(options.Blocklist))
	}
	policy.rules = append(policy.rules, historyRule(options.History, options.HistorySize))
	if options.Breach != nil {
		policy.rules = append(policy.rules, breachRule(options.Breach, options.FailClosed))
	}
	return policy
}

// Validate implements services.PasswordPolicy.
func (p *Policy) Validate(ctx context.Context, subject services.PasswordSubject, candidate string) error {
	for _, rule := range p.rules {
		if err := rule(ctx, subject, candidate); err != nil {
			reason := ""
			if policyErr, ok := err.(*PolicyError); ok {
				reason = policyErr.Reason
			}
			_ = p.audit.Record(ctx, audit.Event{Action: "credential.password_rejected", Outcome: audit.OutcomeDenied, Target: subject.UserID, Reason: reason})
			return err
		}
	}
	return nil
}

// Replaced implements services.PasswordPolicy.
func (p *Policy) Replaced(ctx context.Context, userID, previousHash string) {
	if p.history == nil || p.keep <= 0 || userID == "" || previousHash == "" {
		return
	}
	if err := p.history.Push(ctx, userID, previousHash, p.keep); err != nil {
		log.Printf("credential: password history unavailable: %v", err)
	}
}

func lengthRule(minimum int) Rule {
	return func(_ context.Context, _ services.PasswordSubject, candidate string) error {
		if utf8.RuneCountInString(candidate) < minimum || len(candidate) > maxPasswordBytes || strings.TrimSpace(candidate) == "" {
			return reject(ReasonLength)
		}
		return nil
	}
}

func lowEntropyRule(_ context.Context, _ services.PasswordSubject, candidate string) error {
	distinct := map[rune]struct{}{}
	for _, r := range strings.ToLower(candidate) {
		distinct[r] = struct{}{}
	}
	if len(distinct) < minDistinctRunes {
		return reject(ReasonLowEntropy)
	}
	return nil
}

func contextRule(_ context.Context, subject services.PasswordSubject, candidate string) error {
	lowered := strings.ToLower(candidate)
	local, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(subject.Email)), "@")
	if len(local) >= minContextLength && strings.Contains(lowered, local) || strings.Contains(lowered, serviceIdentifier) {
		return reject(ReasonContext)
	}
	return nil
}

func blocklistRule(list Blocklist) Rule {
	return func(_ context.Context, _ services.PasswordSubject, candidate string) error {
		if list.Contains(candidate) {
			return reject(ReasonBlocklisted)
		}
		return nil
	}
}

func historyRule(store HistoryStore, keep int) Rule {
	return func(ctx context.Context, subject services.PasswordSubject, candidate string) error {
		if subject.CurrentHash != "" && utils.VerifyPassword(subject.CurrentHash, candidate) {
			return reject(ReasonReused)
		}
		if store == nil || keep <= 0 || subject.UserID == "" {
			return nil
		}
		previous, err := store.Previous(ctx, subject.UserID)
		if err != nil {
			return nil // history is advisory; availability over strictness
		}
		for i, hash := range previous {
			if i >= keep {
				break
			}
			if utils.VerifyPassword(hash, candidate) {
				return reject(ReasonReused)
			}
		}
		return nil
	}
}

func breachRule(checker BreachChecker, failClosed bool) Rule {
	return func(ctx context.Context, _ services.PasswordSubject, candidate string) error {
		breached, err := checker.Breached(ctx, candidate)
		if err != nil {
			if failClosed {
				return reject(ReasonUnavailable)
			}
			log.Printf("credential: breach screening skipped: %v", err)
			return nil
		}
		if breached {
			return reject(ReasonBreached)
		}
		return nil
	}
}
