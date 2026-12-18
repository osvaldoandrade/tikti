// Package communications implements Tikti's side of the CFP-122 (platform
// ADR-0032) Communications contracts: the reserved audience, scopes and topic
// names, the two code-admin-api authorities (A: workload bindings, B: the
// Communications service's machine grants) and strict, no-cache clients for
// them. It stores no decision, grant or token.
package communications

import (
	"regexp"
	"slices"
	"strings"

	"github.com/osvaldoandrade/tikti/internal/codeqbinding"
)

const (
	// Audience is the reserved audience of a workload Communications token.
	// Only the communicationsAccess exchange branch may issue it.
	Audience = "code-admin-communications"
	// GrantMarker is the cfg claim of a workload Communications token.
	GrantMarker = "communications"
	// BindingClaim is the workload token's binding object claim.
	BindingClaim = "communications_binding"

	ScopeRead           = "code-admin:communications:read"
	ScopeWrite          = "code-admin:communications:write"
	ScopePlatform       = "code-admin:communications:platform"
	ScopeSend           = "code-admin:communications:send"
	ScopeTemplatesWrite = "code-admin:communications:templates:write"

	PolicyPublish   = "Publish"
	PolicyReadWrite = "ReadWrite"

	// GrantPublish and GrantSubscribe are the machine branch grants.
	GrantPublish   = "Publish"
	GrantSubscribe = "Subscribe"
	// GrantKind is the only machine grant kind.
	GrantKind = "CommunicationsSettings"

	// TopicName is the platform command the machine tokens are bound to.
	TopicName = "cf-communications"
	// ReservedTopicPrefix marks platform commands no tenant may name.
	ReservedTopicPrefix = "cf-"

	// ServiceNamespace and ServiceAccountName are the fixed machine pins.
	ServiceNamespace   = "code-communications"
	ServiceAccountName = "code-admin-communications"

	// The caller authentication of both authorities is the one of
	// /internal/v1/codeq-bindings:authorize (contract section 2).
	AuthorityAudience = codeqbinding.AuthorityAudience
	ServiceSubject    = codeqbinding.ServiceSubject

	BindingSchemaVersion = "communications-binding-authority/v1"
	BindingAuthorityPath = "/internal/v1/communications-bindings:authorize"
	GrantSchemaVersion   = "communications-grant/v1"
	GrantAuthorityPath   = "/internal/v1/communications-grants:authorize"
	GrantOperation       = "exchange"

	ReasonResolved = "Resolved"
)

// bindingDeniedReasons is the closed set of authority A denials (contract 2A).
// An unknown reason is an invalid authority response (fail closed).
var bindingDeniedReasons = []string{
	"FeatureDisabled", "NamespaceNotBound", "ServiceNotFound", "ServiceAmbiguous", "ServiceNotReady",
	"ServiceAccountMismatch", "PlacementMismatch", "NoBinding", "BindingAmbiguous", "PolicyNotAllowed",
	"NotEnrolled", "Disabled",
}

// BindingDeniedReasons returns a copy of the closed authority A denial set.
func BindingDeniedReasons() []string { return slices.Clone(bindingDeniedReasons) }

var (
	opaqueIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	reasonPattern   = regexp.MustCompile(`^[A-Z][A-Za-z]{0,63}$`)
	tenantIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)
)

// ReservedAudience reports whether audience is the reserved Communications
// audience, ignoring case and surrounding space so look-alikes are refused.
func ReservedAudience(audience string) bool {
	return strings.EqualFold(strings.TrimSpace(audience), Audience)
}

// ReservedTopicName reports whether a CodeQ topic name or event type is a
// reserved platform command ("cf-*"), ignoring case and surrounding space.
func ReservedTopicName(name string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), ReservedTopicPrefix)
}

// PolicyScopes maps a binding policy to its exact, sorted scope set.
func PolicyScopes(policy string) ([]string, bool) {
	switch policy {
	case PolicyPublish:
		return []string{ScopeSend}, true
	case PolicyReadWrite:
		return []string{ScopeSend, ScopeTemplatesWrite}, true
	default:
		return nil, false
	}
}

// ValidOpaqueID reports whether value is a bounded opaque object identifier.
func ValidOpaqueID(value string) bool { return opaqueIDPattern.MatchString(value) }

// ValidTenantID reports whether value has the Tikti tenant ID shape.
func ValidTenantID(value string) bool { return tenantIDPattern.MatchString(value) }

// BindingRequest is the exact authority A request
// (CommunicationsBindingAuthorityRequestV1). Every identity field comes from
// the verified projected token and the trusted issuer -> clusterRef map.
type BindingRequest struct {
	SchemaVersion      string `json:"schemaVersion"`
	RequestID          string `json:"requestId"`
	TenantID           string `json:"tenantId"`
	ClusterRef         string `json:"clusterRef"`
	Namespace          string `json:"namespace"`
	ServiceAccountName string `json:"serviceAccountName"`
	ServiceAccountUID  string `json:"serviceAccountUid"`
	PodUID             string `json:"podUid"`
}

// Binding is the one resolved ResourceBinding of authority A.
type Binding struct {
	UID               string `json:"uid"`
	Generation        int64  `json:"generation"`
	Policy            string `json:"policy"`
	ServiceUID        string `json:"serviceUid"`
	ServiceAccountUID string `json:"serviceAccountUid"`
	SettingsUID       string `json:"settingsUid"`
}

// BindingDecision is the exact authority A response
// (CommunicationsBindingAuthorityDecisionV1).
type BindingDecision struct {
	SchemaVersion string   `json:"schemaVersion"`
	RequestID     string   `json:"requestId"`
	Allowed       *bool    `json:"allowed"`
	Reason        string   `json:"reason"`
	Binding       *Binding `json:"binding"`
	Scopes        []string `json:"scopes"`
}

// IsAllowed reports the decoded allowed flag (false when absent).
func (d BindingDecision) IsAllowed() bool { return d.Allowed != nil && *d.Allowed }

// ValidBindingRequest checks the outbound request so a malformed identity is
// refused locally instead of reaching the API.
func ValidBindingRequest(request BindingRequest) bool {
	return request.SchemaVersion == BindingSchemaVersion && codeqbinding.ValidRequest(codeqbinding.AuthorityRequest{
		SchemaVersion: codeqbinding.SchemaVersion, RequestID: request.RequestID, TenantID: request.TenantID,
		ClusterRef: request.ClusterRef, Namespace: request.Namespace, ServiceAccountName: request.ServiceAccountName,
		ServiceAccountUID: request.ServiceAccountUID, PodUID: request.PodUID,
	})
}

// ValidBindingDecision validates a decoded decision strictly against its
// request: a denial carries a closed reason and nothing else; an allowance
// carries exactly one binding for the request's ServiceAccount UID and exactly
// the scopes its policy maps to.
func ValidBindingDecision(request BindingRequest, decision BindingDecision) bool {
	if decision.SchemaVersion != BindingSchemaVersion || decision.RequestID != request.RequestID || decision.Allowed == nil {
		return false
	}
	if !*decision.Allowed {
		return slices.Contains(bindingDeniedReasons, decision.Reason) && decision.Binding == nil && len(decision.Scopes) == 0
	}
	binding := decision.Binding
	if decision.Reason != ReasonResolved || binding == nil {
		return false
	}
	expected, known := PolicyScopes(binding.Policy)
	if !known || !ValidOpaqueID(binding.UID) || binding.Generation < 1 || binding.Generation > 1<<53 ||
		!ValidOpaqueID(binding.ServiceUID) || !ValidOpaqueID(binding.SettingsUID) ||
		binding.ServiceAccountUID != request.ServiceAccountUID {
		return false
	}
	return sameSet(decision.Scopes, expected)
}

// sameSet reports whether got is exactly expected, without duplicates.
func sameSet(got, expected []string) bool {
	if len(got) != len(expected) {
		return false
	}
	sorted := slices.Clone(got)
	slices.Sort(sorted)
	return slices.Equal(sorted, expected)
}

// Identity is the verified machine identity sent to authority B.
type Identity struct {
	ClusterRef         string `json:"clusterRef"`
	Namespace          string `json:"namespace"`
	ServiceAccountName string `json:"serviceAccountName"`
	ServiceAccountUID  string `json:"serviceAccountUid"`
	PodUID             string `json:"podUid"`
}

// GrantRequest is the exact authority B request (CommunicationsGrantRequest).
type GrantRequest struct {
	SchemaVersion      string   `json:"schemaVersion"`
	RequestID          string   `json:"requestId"`
	Operation          string   `json:"operation"`
	GrantKind          string   `json:"grantKind"`
	Grant              string   `json:"grant"`
	Identity           Identity `json:"identity"`
	TenantID           string   `json:"tenantId"`
	SettingsUID        string   `json:"settingsUID"`
	SettingsGeneration int64    `json:"settingsGeneration"`
}

// GrantDecision is the exact authority B response (CommunicationsGrantDecision).
type GrantDecision struct {
	SchemaVersion      string `json:"schemaVersion"`
	RequestID          string `json:"requestId"`
	Allowed            *bool  `json:"allowed"`
	Reason             string `json:"reason"`
	TenantID           string `json:"tenantId"`
	SettingsUID        string `json:"settingsUID"`
	SettingsGeneration int64  `json:"settingsGeneration"`
	TopicID            string `json:"topicId"`
}

// IsAllowed reports the decoded allowed flag (false when absent).
func (d GrantDecision) IsAllowed() bool { return d.Allowed != nil && *d.Allowed }

// ValidGrantRequest checks the outbound machine request shape.
func ValidGrantRequest(request GrantRequest) bool {
	identity := request.Identity
	return request.SchemaVersion == GrantSchemaVersion && request.Operation == GrantOperation &&
		request.GrantKind == GrantKind && (request.Grant == GrantPublish || request.Grant == GrantSubscribe) &&
		ValidTenantID(request.TenantID) && ValidOpaqueID(request.SettingsUID) && request.SettingsGeneration >= 1 &&
		codeqbinding.ValidRequest(codeqbinding.AuthorityRequest{
			SchemaVersion: codeqbinding.SchemaVersion, RequestID: request.RequestID, TenantID: request.TenantID,
			ClusterRef: identity.ClusterRef, Namespace: identity.Namespace, ServiceAccountName: identity.ServiceAccountName,
			ServiceAccountUID: identity.ServiceAccountUID, PodUID: identity.PodUID,
		})
}

// ValidGrantDecision validates a decoded machine decision strictly. A denial
// grants nothing, so only its envelope and a bounded reason are checked; an
// allowance must echo the request's tenant, settings UID and generation and
// name exactly the cf-communications topic.
func ValidGrantDecision(request GrantRequest, decision GrantDecision) bool {
	if decision.SchemaVersion != GrantSchemaVersion || decision.RequestID != request.RequestID || decision.Allowed == nil {
		return false
	}
	if !*decision.Allowed {
		return reasonPattern.MatchString(decision.Reason) && decision.Reason != ReasonResolved
	}
	return decision.Reason == ReasonResolved && decision.TenantID == request.TenantID &&
		decision.SettingsUID == request.SettingsUID && decision.SettingsGeneration == request.SettingsGeneration &&
		decision.TopicID == TopicName
}
