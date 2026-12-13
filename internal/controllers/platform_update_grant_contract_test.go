package controllers

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

type openAPISchema struct {
	Required   []string                  `yaml:"required"`
	Properties map[string]map[string]any `yaml:"properties"`
}

// The documented v1 contract and the Go wire types must not drift.
func TestPlatformUpdateGrantOpenAPIMatchesWireTypes(t *testing.T) {
	raw, err := os.ReadFile("../../docs/openapi/platform-update-grants.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Components struct {
			Schemas map[string]openAPISchema `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]any{
		"LookupRequest":            domain.PlatformUpdateGrantLookupRequest{},
		"LookupResponse":           domain.PlatformUpdateGrantLookupResponse{},
		"GrantNotification":        domain.PlatformUpdateGrantNotification{},
		"Authentication":           domain.PlatformUpdateAuthentication{},
		"GrantSession":             domain.PlatformUpdateGrantSession{},
		"ClusterOwner":             domain.PlatformUpdateClusterOwner{},
		"GrantRequest":             platformUpdateGrantWireRequest{},
		"RevocationRequest":        platformUpdateRevocationWireRequest{},
		"RetiredRevocationRequest": platformUpdateRetiredRevocationWireRequest{},
		"BootstrapRequest":         platformUpdateBootstrapWireRequest{},
		"Grant":                    domain.PlatformUpdateGrant{},
		"GrantResponse":            platformUpdateGrantWireResponse{},
		"Error":                    platformUpdateGrantWireError{},
	} {
		schema, ok := document.Components.Schemas[name]
		if !ok {
			t.Fatalf("schema %s missing", name)
		}
		documented := make([]string, 0, len(schema.Properties))
		for property := range schema.Properties {
			documented = append(documented, property)
		}
		slices.Sort(documented)
		if fields := jsonFields(reflect.TypeOf(value)); !slices.Equal(documented, fields) {
			t.Fatalf("%s: documented %v, Go %v", name, documented, fields)
		}
		for _, required := range schema.Required {
			if _, ok := schema.Properties[required]; !ok {
				t.Fatalf("%s: required %s is not a property", name, required)
			}
		}
	}
	for _, code := range []string{PlatformUpdateGrantCodeInvalid, PlatformUpdateGrantCodeDenied, PlatformUpdateGrantCodeStepUp,
		PlatformUpdateGrantCodeExists, PlatformUpdateGrantCodeNotFound, PlatformUpdateGrantCodeLastHolder, PlatformUpdateGrantCodeUnauthorized,
		PlatformUpdateGrantCodeTooLarge, PlatformUpdateGrantCodeMediaType, PlatformUpdateGrantCodeUnavailable} {
		documented, _ := document.Components.Schemas["Error"].Properties["code"]["enum"].([]any)
		if !slices.Contains(documented, any(code)) {
			t.Fatalf("Error.code does not document %s", code)
		}
	}
	documentedReasons, _ := document.Components.Schemas["LookupResponse"].Properties["reason"]["enum"].([]any)
	var reasons []any
	for _, reason := range domain.PlatformUpdateGrantLookupReasons() {
		reasons = append(reasons, string(reason))
	}
	if !slices.Equal(documentedReasons, reasons) {
		t.Fatalf("LookupResponse.reason documents %v, Go %v", documentedReasons, reasons)
	}
	if got := document.Components.Schemas["LookupRequest"].Properties["grantId"]["pattern"]; got != "^[A-Za-z0-9_.:-]{1,128}$" {
		t.Fatalf("LookupRequest.grantId pattern = %v", got)
	}
	for schema, field := range map[string]string{"LookupRequest": "version", "LookupResponse": "version", "NotGranted": "version",
		"GrantRequest": "version", "RevocationRequest": "version", "RetiredRevocationRequest": "version", "BootstrapRequest": "version",
		"GrantResponse": "version", "Error": "version"} {
		if got := document.Components.Schemas[schema].Properties[field]["const"]; got != domain.PlatformUpdateGrantLookupVersion {
			t.Fatalf("%s.%s const = %v", schema, field, got)
		}
	}
	if got := document.Components.Schemas["GrantNotification"].Properties["type"]["const"]; got != domain.PlatformUpdateGrantNotificationType {
		t.Fatalf("notification type const = %v", got)
	}
	if got := document.Components.Schemas["GrantNotification"].Properties["recipients"]["maxItems"]; got != domain.MaxPlatformUpdateGrantsPerScope {
		t.Fatalf("notification recipients maxItems = %v", got)
	}

	// A refusal serializes without grant details.
	refusal, _ := json.Marshal(domain.NotGrantedPlatformUpdateLookup())
	if string(refusal) != `{"version":"platform-update-grants.tikti/v1","granted":false}` {
		t.Fatalf("refusal wire form = %s", refusal)
	}
	event, err := domain.NewPlatformUpdateGrantNotification(domain.PlatformUpdateGrant{
		ID: "pug_1", Principal: "a", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: "6f1c2d3e-4a5b-4c6d-8e7f-0123456789ab",
		Basis: domain.PlatformUpdateGrantBasisAttach, Grantor: "a", GrantedAt: time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if encoded, _ := json.Marshal(event); !strings.Contains(string(encoded), `"recipients":["a"]`) {
		t.Fatalf("notification wire form = %s", encoded)
	}
}

func jsonFields(typ reflect.Type) []string {
	fields := make([]string, 0, typ.NumField())
	for i := 0; i < typ.NumField(); i++ {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			fields = append(fields, name)
		}
	}
	slices.Sort(fields)
	return fields
}
