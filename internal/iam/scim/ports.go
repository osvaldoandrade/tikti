package scim

import "context"

// Directory provisions SCIM users as tenant-local federated principals.
type Directory interface {
	// Provision creates or updates the principal (SAML external subject =
	// userName) with the given tenant roles and returns its user id.
	Provision(ctx context.Context, tenantID, userName, email string, roles []string) (string, error)
	// SetActive suspends (revoking every token) or re-activates a principal.
	SetActive(ctx context.Context, tenantID, userID string, active bool) error
}

// Store persists SCIM resource records and the tenant bearer token.
type Store interface {
	GetUser(ctx context.Context, tenantID, id string) (*User, error)
	PutUser(ctx context.Context, tenantID string, user *User) error
	DeleteUser(ctx context.Context, tenantID string, user *User) error
	ListUsers(ctx context.Context, tenantID string) ([]*User, error)
	// ReserveUserName binds a userName to id; false if taken by another id.
	ReserveUserName(ctx context.Context, tenantID, userName, id string) (bool, error)
	UserIDByName(ctx context.Context, tenantID, userName string) (string, error)

	GetGroup(ctx context.Context, tenantID, id string) (*Group, error)
	PutGroup(ctx context.Context, tenantID string, group *Group) error
	DeleteGroup(ctx context.Context, tenantID, id string) error
	ListGroups(ctx context.Context, tenantID string) ([]*Group, error)

	SetTokenHash(ctx context.Context, tenantID string, hash []byte) error
	TokenHash(ctx context.Context, tenantID string) ([]byte, error)
	DeleteToken(ctx context.Context, tenantID string) error
}
