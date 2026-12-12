package config

import "fmt"

// CodeAdminCLISessionBinding (codeAdminCLISessionBinding, CFP-121 ADR-0031
// H1, off by default) binds CLI bearers to their Console session (sid, tver),
// accepts Tikti's own MFA method lists in the CLI projection, and makes the
// platform update grant service require and check the native client the API
// names for every presented authentication (docs/18, "Native CLI bearers").
//
// ValidateCodeAdminCLISessionBinding refuses a session binding that could not
// prove anything: it binds CLI bearers issued by the CLI login, so the login
// must be enabled, and it proves sid and tver against the IAM session
// registry, so the registry must be enabled. Disabled, nothing is checked.
func (c *Config) ValidateCodeAdminCLISessionBinding() error {
	if c == nil || !c.CodeAdminCLISessionBinding {
		return nil
	}
	if !c.CodeAdminCLIEnabled {
		return fmt.Errorf("codeAdminCLISessionBinding requires codeAdminCLIEnabled")
	}
	if !c.IAM.Sessions.Enabled {
		return fmt.Errorf("codeAdminCLISessionBinding requires iam.sessions.enabled")
	}
	return nil
}
