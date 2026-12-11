package scim

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
)

const (
	tokenPrefix      = "scim_"
	maxUserNameBytes = 256
)

// adminRoleGroups are group display names that map to tenant administration
// (same vocabulary as SAML role assertions).
var adminRoleGroups = []string{"ADMIN", "COMPANY_ADMIN"}

// Service implements the SCIM use cases.
type Service struct {
	store       Store
	directory   Directory
	audit       audit.Sink
	baseURL     string
	maxPageSize int
	now         func() time.Time
}

// NewService wires the use cases. baseURL is the issuer base URL.
func NewService(store Store, directory Directory, sink audit.Sink, baseURL string, maxPageSize int) (*Service, error) {
	if store == nil || directory == nil || maxPageSize < 1 {
		return nil, errors.New("scim: store, directory and page size are required")
	}
	if sink == nil {
		sink = audit.Discard
	}
	return &Service{store: store, directory: directory, audit: sink, baseURL: strings.TrimRight(baseURL, "/"), maxPageSize: maxPageSize, now: time.Now}, nil
}

// ---- tokens ----------------------------------------------------------------

// IssueToken creates (or replaces) the tenant bearer token.
func (s *Service) IssueToken(ctx context.Context, tenantID, actor string) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", errUnavailable
	}
	secret := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(secret))
	if err := s.store.SetTokenHash(ctx, tenantID, sum[:]); err != nil {
		return "", errUnavailable
	}
	s.record(ctx, tenantID, actor, "scim.token.issue", "")
	return tokenPrefix + tenantID + "." + secret, nil
}

// RevokeToken disables SCIM for the tenant.
func (s *Service) RevokeToken(ctx context.Context, tenantID, actor string) error {
	if err := s.store.DeleteToken(ctx, tenantID); err != nil {
		return errUnavailable
	}
	s.record(ctx, tenantID, actor, "scim.token.revoke", "")
	return nil
}

// Authenticate verifies a bearer token for the path tenant.
func (s *Service) Authenticate(ctx context.Context, tenantID, bearer string) error {
	tokenTenant, secret, found := strings.Cut(strings.TrimPrefix(bearer, tokenPrefix), ".")
	if !strings.HasPrefix(bearer, tokenPrefix) || !found || tokenTenant != tenantID || secret == "" {
		return errUnauthorized
	}
	stored, err := s.store.TokenHash(ctx, tenantID)
	if err != nil || len(stored) == 0 {
		return errUnauthorized
	}
	sum := sha256.Sum256([]byte(secret))
	if subtle.ConstantTimeCompare(stored, sum[:]) != 1 {
		return errUnauthorized
	}
	return nil
}

// ---- users -----------------------------------------------------------------

func validUserName(name string) bool {
	return strings.TrimSpace(name) == name && name != "" && len(name) <= maxUserNameBytes
}

func emailOf(user *User) (string, error) {
	email := strings.TrimSpace(user.PrimaryEmail())
	if email == "" && strings.Contains(user.UserName, "@") {
		email = user.UserName
	}
	if email == "" || !strings.Contains(email, "@") {
		return "", errBadRequest("invalidValue", "a primary e-mail is required")
	}
	return strings.ToLower(email), nil
}

// CreateUser provisions a user.
func (s *Service) CreateUser(ctx context.Context, tenantID string, input User) (*User, error) {
	if !validUserName(input.UserName) {
		return nil, errBadRequest("invalidValue", "userName is required")
	}
	email, err := emailOf(&input)
	if err != nil {
		return nil, err
	}
	if existing, err := s.store.UserIDByName(ctx, tenantID, input.UserName); err != nil {
		return nil, errUnavailable
	} else if existing != "" {
		return nil, errUniqueness
	}
	id, err := s.directory.Provision(ctx, tenantID, input.UserName, email, []string{"COMPANY_EMPLOYEE"})
	if err != nil {
		return nil, errUnavailable
	}
	reserved, err := s.store.ReserveUserName(ctx, tenantID, input.UserName, id)
	if err != nil {
		return nil, errUnavailable
	}
	if !reserved {
		return nil, errUniqueness
	}
	now := s.now().UTC()
	user := input
	user.ID, user.Groups = id, nil
	user.Meta = Meta{ResourceType: "User", Created: now, LastModified: now}
	if err := s.directory.SetActive(ctx, tenantID, id, user.IsActive()); err != nil {
		return nil, errUnavailable
	}
	if err := s.store.PutUser(ctx, tenantID, &user); err != nil {
		return nil, errUnavailable
	}
	s.record(ctx, tenantID, "", "scim.user.create", id)
	return s.presentUser(ctx, tenantID, &user)
}

// GetUser returns a user.
func (s *Service) GetUser(ctx context.Context, tenantID, id string) (*User, error) {
	user, err := s.store.GetUser(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	return s.presentUser(ctx, tenantID, user)
}

// ListUsers lists users with an optional userName/externalId filter.
func (s *Service) ListUsers(ctx context.Context, tenantID, rawFilter string, startIndex, count int) (*ListResponse, error) {
	filter, err := ParseFilter(rawFilter, "userName", "externalId")
	if err != nil {
		return nil, err
	}
	users, err := s.store.ListUsers(ctx, tenantID)
	if err != nil {
		return nil, errUnavailable
	}
	slices.SortFunc(users, func(a, b *User) int { return a.Meta.Created.Compare(b.Meta.Created) })
	matched := make([]any, 0, len(users))
	for _, user := range users {
		if filter != nil {
			value := user.UserName
			if filter.Attribute == "externalId" {
				value = user.ExternalID
			}
			// userName is case-insensitive (RFC 7643 §4.1.1).
			if filter.Attribute == "userName" && !strings.EqualFold(value, filter.Value) || filter.Attribute == "externalId" && value != filter.Value {
				continue
			}
		}
		presented, err := s.presentUser(ctx, tenantID, user)
		if err != nil {
			return nil, err
		}
		matched = append(matched, presented)
	}
	return s.page(matched, startIndex, count), nil
}

// ReplaceUser implements PUT.
func (s *Service) ReplaceUser(ctx context.Context, tenantID, id string, input User) (*User, error) {
	current, err := s.store.GetUser(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(input.UserName, current.UserName) {
		return nil, errBadRequest("mutability", "userName is bound to the SAML NameID and cannot change")
	}
	input.ID, input.UserName, input.Meta = id, current.UserName, current.Meta
	return s.saveUser(ctx, tenantID, current, &input)
}

// PatchUser implements PATCH.
func (s *Service) PatchUser(ctx context.Context, tenantID, id string, patch PatchRequest) (*User, error) {
	current, err := s.store.GetUser(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	next := *current
	next.Emails = slices.Clone(current.Emails)
	if current.Name != nil {
		name := *current.Name
		next.Name = &name
	}
	for _, operation := range patch.Operations {
		if err := applyUserOperation(&next, operation); err != nil {
			return nil, err
		}
	}
	return s.saveUser(ctx, tenantID, current, &next)
}

func (s *Service) saveUser(ctx context.Context, tenantID string, current, next *User) (*User, error) {
	email, err := emailOf(next)
	if err != nil {
		return nil, err
	}
	currentEmail, _ := emailOf(current)
	if email != currentEmail {
		roles, err := s.rolesFor(ctx, tenantID, current.ID)
		if err != nil {
			return nil, err
		}
		if _, err := s.directory.Provision(ctx, tenantID, current.UserName, email, roles); err != nil {
			return nil, errUnavailable
		}
	}
	if next.IsActive() != current.IsActive() {
		if err := s.directory.SetActive(ctx, tenantID, current.ID, next.IsActive()); err != nil {
			return nil, errUnavailable
		}
		action := "scim.user.reactivate"
		if !next.IsActive() {
			action = "scim.user.deactivate"
		}
		s.record(ctx, tenantID, "", action, current.ID)
	}
	next.Meta.LastModified = s.now().UTC()
	next.Groups = nil
	if err := s.store.PutUser(ctx, tenantID, next); err != nil {
		return nil, errUnavailable
	}
	return s.presentUser(ctx, tenantID, next)
}

// DeleteUser deprovisions a user: suspended in Tikti, removed from SCIM.
func (s *Service) DeleteUser(ctx context.Context, tenantID, id string) error {
	user, err := s.store.GetUser(ctx, tenantID, id)
	if err != nil {
		return err
	}
	if err := s.directory.SetActive(ctx, tenantID, id, false); err != nil {
		return errUnavailable
	}
	groups, err := s.store.ListGroups(ctx, tenantID)
	if err != nil {
		return errUnavailable
	}
	for _, group := range groups {
		before := len(group.Members)
		group.Members = slices.DeleteFunc(group.Members, func(member Ref) bool { return member.Value == id })
		if len(group.Members) != before {
			if err := s.store.PutGroup(ctx, tenantID, group); err != nil {
				return errUnavailable
			}
		}
	}
	if err := s.store.DeleteUser(ctx, tenantID, user); err != nil {
		return errUnavailable
	}
	s.record(ctx, tenantID, "", "scim.user.delete", id)
	return nil
}

func (s *Service) presentUser(ctx context.Context, tenantID string, user *User) (*User, error) {
	out := *user
	out.Schemas = []string{SchemaUser}
	active := user.IsActive()
	out.Active = &active
	out.Meta.ResourceType = "User"
	out.Meta.Location = s.location(tenantID, "Users", user.ID)
	groups, err := s.store.ListGroups(ctx, tenantID)
	if err != nil {
		return nil, errUnavailable
	}
	out.Groups = nil
	for _, group := range groups {
		if slices.ContainsFunc(group.Members, func(member Ref) bool { return member.Value == user.ID }) {
			out.Groups = append(out.Groups, Ref{Value: group.ID, Display: group.DisplayName, Ref: s.location(tenantID, "Groups", group.ID)})
		}
	}
	return &out, nil
}

// ---- groups ----------------------------------------------------------------

// CreateGroup creates a group and applies member roles.
func (s *Service) CreateGroup(ctx context.Context, tenantID string, input Group) (*Group, error) {
	if strings.TrimSpace(input.DisplayName) == "" {
		return nil, errBadRequest("invalidValue", "displayName is required")
	}
	if err := s.ensureMembers(ctx, tenantID, input.Members); err != nil {
		return nil, err
	}
	now := s.now().UTC()
	group := input
	group.ID = uuid.NewString()
	group.Meta = Meta{ResourceType: "Group", Created: now, LastModified: now}
	if err := s.store.PutGroup(ctx, tenantID, &group); err != nil {
		return nil, errUnavailable
	}
	if err := s.reconcileRoles(ctx, tenantID, memberIDs(group.Members)); err != nil {
		return nil, err
	}
	s.record(ctx, tenantID, "", "scim.group.create", group.ID)
	return s.presentGroup(tenantID, &group), nil
}

// GetGroup returns a group.
func (s *Service) GetGroup(ctx context.Context, tenantID, id string) (*Group, error) {
	group, err := s.store.GetGroup(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	return s.presentGroup(tenantID, group), nil
}

// ListGroups lists groups with an optional displayName filter.
func (s *Service) ListGroups(ctx context.Context, tenantID, rawFilter string, startIndex, count int) (*ListResponse, error) {
	filter, err := ParseFilter(rawFilter, "displayName", "externalId")
	if err != nil {
		return nil, err
	}
	groups, err := s.store.ListGroups(ctx, tenantID)
	if err != nil {
		return nil, errUnavailable
	}
	slices.SortFunc(groups, func(a, b *Group) int { return a.Meta.Created.Compare(b.Meta.Created) })
	matched := make([]any, 0, len(groups))
	for _, group := range groups {
		if filter != nil {
			value := group.DisplayName
			if filter.Attribute == "externalId" {
				value = group.ExternalID
			}
			if value != filter.Value {
				continue
			}
		}
		matched = append(matched, s.presentGroup(tenantID, group))
	}
	return s.page(matched, startIndex, count), nil
}

// ReplaceGroup implements PUT.
func (s *Service) ReplaceGroup(ctx context.Context, tenantID, id string, input Group) (*Group, error) {
	current, err := s.store.GetGroup(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	next := input
	next.ID, next.Meta = id, current.Meta
	return s.saveGroup(ctx, tenantID, current, &next)
}

// PatchGroup implements PATCH.
func (s *Service) PatchGroup(ctx context.Context, tenantID, id string, patch PatchRequest) (*Group, error) {
	current, err := s.store.GetGroup(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	next := *current
	next.Members = slices.Clone(current.Members)
	for _, operation := range patch.Operations {
		if err := applyGroupOperation(&next, operation); err != nil {
			return nil, err
		}
	}
	return s.saveGroup(ctx, tenantID, current, &next)
}

func (s *Service) saveGroup(ctx context.Context, tenantID string, current, next *Group) (*Group, error) {
	if strings.TrimSpace(next.DisplayName) == "" {
		return nil, errBadRequest("invalidValue", "displayName is required")
	}
	next.Members = dedupeMembers(next.Members)
	if err := s.ensureMembers(ctx, tenantID, next.Members); err != nil {
		return nil, err
	}
	next.Meta.LastModified = s.now().UTC()
	if err := s.store.PutGroup(ctx, tenantID, next); err != nil {
		return nil, errUnavailable
	}
	affected := append(memberIDs(current.Members), memberIDs(next.Members)...)
	if err := s.reconcileRoles(ctx, tenantID, affected); err != nil {
		return nil, err
	}
	s.record(ctx, tenantID, "", "scim.group.update", next.ID)
	return s.presentGroup(tenantID, next), nil
}

// DeleteGroup removes a group and recomputes its former members' roles.
func (s *Service) DeleteGroup(ctx context.Context, tenantID, id string) error {
	group, err := s.store.GetGroup(ctx, tenantID, id)
	if err != nil {
		return err
	}
	if err := s.store.DeleteGroup(ctx, tenantID, id); err != nil {
		return errUnavailable
	}
	if err := s.reconcileRoles(ctx, tenantID, memberIDs(group.Members)); err != nil {
		return err
	}
	s.record(ctx, tenantID, "", "scim.group.delete", id)
	return nil
}

func (s *Service) presentGroup(tenantID string, group *Group) *Group {
	out := *group
	out.Schemas = []string{SchemaGroup}
	out.Meta.ResourceType = "Group"
	out.Meta.Location = s.location(tenantID, "Groups", group.ID)
	out.Members = make([]Ref, 0, len(group.Members))
	for _, member := range group.Members {
		out.Members = append(out.Members, Ref{Value: member.Value, Display: member.Display, Ref: s.location(tenantID, "Users", member.Value)})
	}
	return &out
}

func (s *Service) ensureMembers(ctx context.Context, tenantID string, members []Ref) error {
	for _, member := range members {
		if _, err := s.store.GetUser(ctx, tenantID, member.Value); err != nil {
			return errBadRequest("invalidValue", fmt.Sprintf("member %q is not a provisioned user", member.Value))
		}
	}
	return nil
}

// rolesFor derives the tenant role of a user from group membership.
func (s *Service) rolesFor(ctx context.Context, tenantID, userID string) ([]string, error) {
	groups, err := s.store.ListGroups(ctx, tenantID)
	if err != nil {
		return nil, errUnavailable
	}
	for _, group := range groups {
		isMember := slices.ContainsFunc(group.Members, func(member Ref) bool { return member.Value == userID })
		if isMember && slices.ContainsFunc(adminRoleGroups, func(name string) bool { return strings.EqualFold(name, strings.TrimSpace(group.DisplayName)) }) {
			return []string{"COMPANY_ADMIN"}, nil
		}
	}
	return []string{"COMPANY_EMPLOYEE"}, nil
}

func (s *Service) reconcileRoles(ctx context.Context, tenantID string, userIDs []string) error {
	slices.Sort(userIDs)
	for _, id := range slices.Compact(userIDs) {
		user, err := s.store.GetUser(ctx, tenantID, id)
		if err != nil {
			continue // deleted meanwhile
		}
		email, err := emailOf(user)
		if err != nil {
			continue
		}
		roles, err := s.rolesFor(ctx, tenantID, id)
		if err != nil {
			return err
		}
		if _, err := s.directory.Provision(ctx, tenantID, user.UserName, email, roles); err != nil {
			return errUnavailable
		}
	}
	return nil
}

func (s *Service) page(items []any, startIndex, count int) *ListResponse {
	if startIndex < 1 {
		startIndex = 1
	}
	if count <= 0 || count > s.maxPageSize {
		count = s.maxPageSize
	}
	total := len(items)
	from := min(startIndex-1, total)
	to := min(from+count, total)
	return &ListResponse{Schemas: []string{SchemaListResponse}, TotalResults: total, StartIndex: startIndex, ItemsPerPage: to - from, Resources: items[from:to]}
}

func (s *Service) location(tenantID, resource, id string) string {
	return s.baseURL + "/scim/v2/" + tenantID + "/" + resource + "/" + id
}

func (s *Service) record(ctx context.Context, tenantID, actor, action, target string) {
	if actor == "" {
		actor = "scim:" + tenantID
	}
	_ = s.audit.Record(ctx, audit.Event{Time: s.now().UTC(), Action: action, Outcome: audit.OutcomeSuccess, TenantID: tenantID, Actor: actor, Target: target})
}

func memberIDs(members []Ref) []string {
	out := make([]string, 0, len(members))
	for _, member := range members {
		out = append(out, member.Value)
	}
	return out
}

func dedupeMembers(members []Ref) []Ref {
	seen := map[string]struct{}{}
	out := make([]Ref, 0, len(members))
	for _, member := range members {
		if _, dup := seen[member.Value]; dup || member.Value == "" {
			continue
		}
		seen[member.Value] = struct{}{}
		out = append(out, Ref{Value: member.Value, Display: member.Display})
	}
	return out
}
