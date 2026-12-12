package config

import (
	"strings"
	"testing"
)

// codeAdminCLISessionBinding (CFP-121, ADR-0031 H1) defaults to false.
func TestCodeAdminCLISessionBindingDefaultsOff(t *testing.T) {
	cfg, err := LoadConfig(writeTempConfig(t, `{}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CodeAdminCLISessionBinding {
		t.Fatal("codeAdminCLISessionBinding must default to false")
	}
	if err := cfg.ValidateCodeAdminCLISessionBinding(); err != nil {
		t.Fatalf("disabled binding must not be validated: %v", err)
	}
	cfg, err = LoadConfig(writeTempConfig(t, "codeAdminCLISessionBinding: true\n"))
	if err != nil || !cfg.CodeAdminCLISessionBinding {
		t.Fatalf("explicit binding not loaded: %v", err)
	}
}

func TestCodeAdminCLISessionBindingRequiresTheLoginAndTheRegistry(t *testing.T) {
	for _, test := range []struct {
		name string
		cfg  Config
		want string
	}{
		{"off", Config{}, ""},
		{"off with nothing else", Config{CodeAdminCLIEnabled: true}, ""},
		{"no CLI login", Config{CodeAdminCLISessionBinding: true, IAM: IAMConfig{Sessions: SessionsConfig{Enabled: true}}}, "requires codeAdminCLIEnabled"},
		{"no session registry", Config{CodeAdminCLISessionBinding: true, CodeAdminCLIEnabled: true}, "requires iam.sessions.enabled"},
		{"complete", Config{CodeAdminCLISessionBinding: true, CodeAdminCLIEnabled: true, IAM: IAMConfig{Sessions: SessionsConfig{Enabled: true}}}, ""},
	} {
		err := test.cfg.ValidateCodeAdminCLISessionBinding()
		if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
			t.Fatalf("%s: error = %v, want %q", test.name, err, test.want)
		}
	}
	var missing *Config
	if err := missing.ValidateCodeAdminCLISessionBinding(); err != nil {
		t.Fatal(err)
	}
}
