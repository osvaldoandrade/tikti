package scim

import (
	"strconv"
	"strings"
)

// Filter is the supported `attribute eq "value"` expression.
type Filter struct {
	Attribute string
	Value     string
}

// ParseFilter parses an optional filter. Only `eq` on a single attribute is
// supported; anything else is an invalidFilter error.
func ParseFilter(raw string, allowed ...string) (*Filter, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	attribute, rest, found := strings.Cut(raw, " ")
	if !found {
		return nil, errBadRequest("invalidFilter", "unsupported filter")
	}
	operator, value, found := strings.Cut(strings.TrimSpace(rest), " ")
	if !found || !strings.EqualFold(operator, "eq") {
		return nil, errBadRequest("invalidFilter", "only the eq operator is supported")
	}
	unquoted, err := strconv.Unquote(strings.TrimSpace(value))
	if err != nil {
		return nil, errBadRequest("invalidFilter", "filter value must be a quoted string")
	}
	for _, candidate := range allowed {
		if strings.EqualFold(candidate, attribute) {
			return &Filter{Attribute: candidate, Value: unquoted}, nil
		}
	}
	return nil, errBadRequest("invalidFilter", "unsupported filter attribute")
}
