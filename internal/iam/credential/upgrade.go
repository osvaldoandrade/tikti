package credential

import (
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/internal/utils"
)

// Argon2idUpgrader rehashes bcrypt verifiers to Argon2id on sign-in.
type Argon2idUpgrader struct{}

var _ services.PasswordUpgrader = Argon2idUpgrader{}

// NeedsUpgrade implements services.PasswordUpgrader.
func (Argon2idUpgrader) NeedsUpgrade(encoded string) bool {
	return encoded != "" && !utils.IsArgon2idHash(encoded)
}

// Upgrade implements services.PasswordUpgrader.
func (Argon2idUpgrader) Upgrade(password string) (string, error) {
	return utils.HashPasswordArgon2id(password)
}
