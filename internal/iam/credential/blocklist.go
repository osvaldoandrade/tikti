package credential

import (
	_ "embed"
	"strings"
	"unicode"
)

//go:embed blocklist.txt
var embeddedBlocklist string

// Blocklist is a set of normalized forbidden passwords.
type Blocklist map[string]struct{}

// NewBlocklist returns the embedded list plus extra newline-separated entries.
func NewBlocklist(extra string) Blocklist {
	list := Blocklist{}
	for _, source := range []string{embeddedBlocklist, extra} {
		for _, line := range strings.Split(source, "\n") {
			if entry := strings.ToLower(strings.TrimSpace(line)); entry != "" && !strings.HasPrefix(entry, "#") {
				list[entry] = struct{}{}
			}
		}
	}
	return list
}

// Contains reports whether candidate, or candidate without a trailing run of
// digits and symbols ("Password2026!" → "password"), is blocklisted.
func (b Blocklist) Contains(candidate string) bool {
	normalized := strings.ToLower(strings.TrimSpace(candidate))
	if _, found := b[normalized]; found {
		return true
	}
	base := strings.TrimRightFunc(normalized, func(r rune) bool { return unicode.IsDigit(r) || unicode.IsPunct(r) || unicode.IsSymbol(r) })
	_, found := b[base]
	return base != "" && found
}
