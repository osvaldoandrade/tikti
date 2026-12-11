package controllers

import (
	"errors"

	"github.com/gin-gonic/gin"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// passwordPolicyViolation is satisfied by credential.PolicyError without the
// delivery layer depending on the IAM credential package.
type passwordPolicyViolation interface {
	PolicyReason() string
}

// invalidArgumentBody renders a 400 body. Password policy rejections add the
// stable `reason` (docs/iam/06-credential-hardening.md) so clients can tell
// users why a password was refused; nothing else about the input is echoed.
func invalidArgumentBody(err error) gin.H {
	body := gin.H{"error": domain.ErrInvalidArgument.Error()}
	var violation passwordPolicyViolation
	if errors.As(err, &violation) && violation.PolicyReason() != "" {
		body["reason"] = violation.PolicyReason()
	}
	return body
}
