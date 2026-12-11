package scim

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
)

type principal struct {
	userName, email string
	roles           []string
	active          bool
	version         int
}

type fakeDirectory struct{ users map[string]*principal }

func (f *fakeDirectory) Provision(_ context.Context, _ string, userName, email string, roles []string) (string, error) {
	for id, p := range f.users {
		if p.userName == userName {
			p.email, p.roles = email, roles
			return id, nil
		}
	}
	id := fmt.Sprintf("u-%d", len(f.users)+1)
	f.users[id] = &principal{userName: userName, email: email, roles: roles, active: true}
	return id, nil
}

func (f *fakeDirectory) SetActive(_ context.Context, _ string, id string, active bool) error {
	p := f.users[id]
	if p.active && !active {
		p.version++
	}
	p.active = active
	return nil
}

func newSCIM(t *testing.T) (*Service, *fakeDirectory) {
	t.Helper()
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	directory := &fakeDirectory{users: map[string]*principal{}}
	svc, err := NewService(NewRedisStore(client), directory, nil, "https://id.example", 2)
	if err != nil {
		t.Fatal(err)
	}
	return svc, directory
}

func status(err error) int {
	var scimErr *Error
	if errors.As(err, &scimErr) {
		return scimErr.Status
	}
	return 0
}

func TestFilterParser(t *testing.T) {
	f, err := ParseFilter(`userName eq "Alice@Example.com"`, "userName")
	if err != nil || f.Attribute != "userName" || f.Value != "Alice@Example.com" {
		t.Fatalf("%+v %v", f, err)
	}
	for _, raw := range []string{`userName co "a"`, `userName eq alice`, `title eq "x"`, `userName`} {
		if _, err := ParseFilter(raw, "userName"); status(err) != http.StatusBadRequest {
			t.Fatalf("%q accepted", raw)
		}
	}
}

func TestUserLifecycleAndDeprovisioning(t *testing.T) {
	svc, directory := newSCIM(t)
	ctx := context.Background()
	user, err := svc.CreateUser(ctx, "acme", User{UserName: "alice@acme.com", Name: &Name{GivenName: "Alice"}})
	if err != nil || user.ID == "" || !*user.Active || user.Meta.Location != "https://id.example/scim/v2/acme/Users/"+user.ID {
		t.Fatalf("create: %+v %v", user, err)
	}
	if _, err := svc.CreateUser(ctx, "acme", User{UserName: "ALICE@acme.com"}); status(err) != http.StatusConflict {
		t.Fatalf("duplicate userName: %v", err)
	}
	// Entra ID deactivation shape: string "False", no schema on value.
	patched, err := svc.PatchUser(ctx, "acme", user.ID, PatchRequest{Operations: []PatchOperation{{Op: "Replace", Path: "active", Value: "False"}}})
	if err != nil || *patched.Active || directory.users[user.ID].active || directory.users[user.ID].version != 1 {
		t.Fatalf("deactivate: %+v %v %+v", patched, err, directory.users[user.ID])
	}
	// Okta reactivation shape: no path, object value.
	if _, err := svc.PatchUser(ctx, "acme", user.ID, PatchRequest{Operations: []PatchOperation{{Op: "replace", Value: map[string]any{"active": true, "displayName": "Alice A."}}}}); err != nil || !directory.users[user.ID].active {
		t.Fatalf("reactivate: %v", err)
	}
	if _, err := svc.PatchUser(ctx, "acme", user.ID, PatchRequest{Operations: []PatchOperation{{Op: "replace", Path: `emails[type eq "work"].value`, Value: "alice.a@acme.com"}}}); err != nil || directory.users[user.ID].email != "alice.a@acme.com" {
		t.Fatalf("email patch: %v %+v", err, directory.users[user.ID])
	}
	if _, err := svc.PatchUser(ctx, "acme", user.ID, PatchRequest{Operations: []PatchOperation{{Op: "replace", Path: "userName", Value: "mallory@acme.com"}}}); status(err) != http.StatusBadRequest {
		t.Fatalf("userName change accepted: %v", err)
	}
	if err := svc.DeleteUser(ctx, "acme", user.ID); err != nil {
		t.Fatal(err)
	}
	if directory.users[user.ID].active {
		t.Fatal("deleted user still active in Tikti")
	}
	if _, err := svc.GetUser(ctx, "acme", user.ID); status(err) != http.StatusNotFound {
		t.Fatalf("deleted user still readable: %v", err)
	}
	again, err := svc.CreateUser(ctx, "acme", User{UserName: "alice@acme.com"})
	if err != nil || again.ID != user.ID || !directory.users[user.ID].active {
		t.Fatalf("re-provisioning must reactivate the same principal: %+v %v", again, err)
	}
	if _, err := svc.GetUser(ctx, "globex", user.ID); status(err) != http.StatusNotFound {
		t.Fatal("cross-tenant read")
	}
}

func TestGroupsDriveTenantRoles(t *testing.T) {
	svc, directory := newSCIM(t)
	ctx := context.Background()
	alice, _ := svc.CreateUser(ctx, "acme", User{UserName: "alice@acme.com"})
	bob, _ := svc.CreateUser(ctx, "acme", User{UserName: "bob@acme.com"})
	admins, err := svc.CreateGroup(ctx, "acme", Group{DisplayName: "COMPANY_ADMIN", Members: []Ref{{Value: alice.ID}}})
	if err != nil || directory.users[alice.ID].roles[0] != "COMPANY_ADMIN" || directory.users[bob.ID].roles[0] != "COMPANY_EMPLOYEE" {
		t.Fatalf("group create: %v %+v", err, directory.users)
	}
	if _, err := svc.CreateGroup(ctx, "acme", Group{DisplayName: "x", Members: []Ref{{Value: "ghost"}}}); status(err) != http.StatusBadRequest {
		t.Fatal("unknown member accepted")
	}
	// Entra ID add/remove member shapes.
	if _, err := svc.PatchGroup(ctx, "acme", admins.ID, PatchRequest{Operations: []PatchOperation{{Op: "Add", Path: "members", Value: []any{map[string]any{"value": bob.ID}}}}}); err != nil || directory.users[bob.ID].roles[0] != "COMPANY_ADMIN" {
		t.Fatalf("add member: %v", err)
	}
	if _, err := svc.PatchGroup(ctx, "acme", admins.ID, PatchRequest{Operations: []PatchOperation{{Op: "Remove", Path: fmt.Sprintf(`members[value eq "%s"]`, alice.ID)}}}); err != nil || directory.users[alice.ID].roles[0] != "COMPANY_EMPLOYEE" {
		t.Fatalf("remove member: %v %+v", err, directory.users[alice.ID])
	}
	fetched, _ := svc.GetUser(ctx, "acme", bob.ID)
	if len(fetched.Groups) != 1 || fetched.Groups[0].Display != "COMPANY_ADMIN" {
		t.Fatalf("user groups: %+v", fetched.Groups)
	}
	if err := svc.DeleteUser(ctx, "acme", bob.ID); err != nil {
		t.Fatal(err)
	}
	group, _ := svc.GetGroup(ctx, "acme", admins.ID)
	if len(group.Members) != 0 {
		t.Fatal("deleted user remained a member")
	}
	if err := svc.DeleteGroup(ctx, "acme", admins.ID); err != nil {
		t.Fatal(err)
	}
}

func TestListPagingAndFilters(t *testing.T) {
	svc, _ := newSCIM(t)
	ctx := context.Background()
	for _, name := range []string{"a@acme.com", "b@acme.com", "c@acme.com"} {
		if _, err := svc.CreateUser(ctx, "acme", User{UserName: name}); err != nil {
			t.Fatal(err)
		}
	}
	page, err := svc.ListUsers(ctx, "acme", "", 1, 0)
	if err != nil || page.TotalResults != 3 || page.ItemsPerPage != 2 {
		t.Fatalf("page 1: %+v %v", page, err)
	}
	page, _ = svc.ListUsers(ctx, "acme", "", 3, 2)
	if page.ItemsPerPage != 1 {
		t.Fatalf("page 2: %+v", page)
	}
	page, _ = svc.ListUsers(ctx, "acme", `userName eq "B@ACME.COM"`, 1, 10)
	if page.TotalResults != 1 {
		t.Fatalf("case-insensitive userName filter: %+v", page)
	}
}

func TestTokenAuthentication(t *testing.T) {
	svc, _ := newSCIM(t)
	ctx := context.Background()
	if err := svc.Authenticate(ctx, "acme", "scim_acme.x"); err == nil {
		t.Fatal("authenticated without a token")
	}
	token, err := svc.IssueToken(ctx, "acme", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Authenticate(ctx, "acme", token); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if err := svc.Authenticate(ctx, "globex", token); err == nil {
		t.Fatal("token accepted for another tenant")
	}
	rotated, _ := svc.IssueToken(ctx, "acme", "admin")
	if err := svc.Authenticate(ctx, "acme", token); err == nil {
		t.Fatal("rotated token still valid")
	}
	_ = svc.RevokeToken(ctx, "acme", "admin")
	if err := svc.Authenticate(ctx, "acme", rotated); err == nil {
		t.Fatal("revoked token still valid")
	}
}
