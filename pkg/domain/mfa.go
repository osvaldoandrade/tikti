package domain

// MFA challenge kinds returned instead of a session (docs/iam/02-mfa.md).
const (
	MFAChallengeRequired           = "MFA_REQUIRED"
	MFAChallengeEnrollmentRequired = "MFA_ENROLLMENT_REQUIRED"
)

// MFAChallengeError is returned by password sign-in when a second factor or
// a forced enrolment must complete before any idToken is issued.
type MFAChallengeError struct {
	Kind       string
	Credential string
	Methods    []string
}

func (e *MFAChallengeError) Error() string { return "multi-factor authentication required" }
