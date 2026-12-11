package services

import (
	"errors"
	"strings"
	"testing"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func passwordRejectionReason(err error) string {
	var violation interface{ PolicyReason() string }
	if errors.As(err, &violation) {
		return violation.PolicyReason()
	}
	return ""
}

func TestCheckNewPasswordShapeReportsLength(t *testing.T) {
	for _, candidate := range []string{"", "   ", "short-pw", strings.Repeat("x", directoryPasswordMaximum+1)} {
		err := checkNewPasswordShape(candidate)
		if !errors.Is(err, domain.ErrInvalidArgument) || passwordRejectionReason(err) != "length" {
			t.Fatalf("%d bytes: %v", len(candidate), err)
		}
	}
	if err := checkNewPasswordShape("a long enough pass phrase"); err != nil {
		t.Fatalf("valid password rejected: %v", err)
	}
}
