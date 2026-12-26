package repository

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// A field added to domain.User and not to userFields makes every account that
// carries it unreadable: it can be created and never signs in (FU-191).
func TestStrictReadersKnowEveryStoredUserField(t *testing.T) {
	known := map[string]struct{}{}
	user := reflect.TypeOf(domain.User{})
	for index := range user.NumField() {
		name, _, _ := strings.Cut(user.Field(index).Tag.Get("json"), ",")
		if name == "" || name == "-" {
			t.Fatalf("domain.User.%s has no stored name", user.Field(index).Name)
		}
		known[name] = struct{}{}
	}
	if !reflect.DeepEqual(known, userFields) {
		t.Fatalf("stored fields = %v, strict readers accept %v", known, userFields)
	}
}

func TestStrictReadersAcceptAWorkloadAccount(t *testing.T) {
	for _, marker := range []string{
		"", domain.UserProvisionedByWorkloadAccountBFF, domain.UserProvisionedByWorkloadAccountBFFBackfill,
	} {
		server := miniredis.RunT(t)
		client := redis.NewClient(&redis.Options{Addr: server.Addr()})
		t.Cleanup(func() { _ = client.Close() })
		ctx, id, tenant := context.Background(), "0b8f1c8e-5a4b-4c5e-9d55-0f0b5a4c1d11", "storifly"
		users := NewRedisRepo(client)
		if err := users.CreateUser(ctx, &domain.User{
			Id: id, Email: "person@example.com", Password: "hash", Role: domain.RoleCompanyEmployee,
			Status: domain.UserStatusActive, CompanyId: &tenant, AuthSource: domain.AuthSourcePassword, ProvisionedBy: marker,
		}); err != nil {
			t.Fatal(err)
		}
		read := func(when string) {
			t.Helper()
			directory, err := NewIdentityDirectoryRepository(client).GetDirectoryUser(ctx, id)
			if err != nil || directory == nil || directory.HomeTenantID != tenant {
				t.Fatalf("marker %q, %s: directory user = %+v, %v", marker, when, directory, err)
			}
			exact, err := users.(ExactUserRepository).GetExact(ctx, id)
			if err != nil || exact == nil || exact.Id != id {
				t.Fatalf("marker %q, %s: exact user = %+v, %v", marker, when, exact, err)
			}
		}
		read("after registration")
		stored, err := users.FindByEmail(ctx, "person@example.com")
		if err != nil || stored == nil || stored.ProvisionedBy != marker {
			t.Fatalf("stored user = %+v, %v", stored, err)
		}
		stored.Password = "another hash"
		if err := users.UpdateUser(ctx, stored); err != nil {
			t.Fatal(err)
		}
		read("after an update")
		if after, err := users.FindByEmail(ctx, "person@example.com"); err != nil || after.ProvisionedBy != marker || after.Revision < 1 {
			t.Fatalf("updated user = %+v, %v", after, err)
		}
	}
}
