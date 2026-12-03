package config

import (
	"os/exec"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestCLIEnrollmentHelmContract(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("requires helm")
	}
	for _, tc := range []struct {
		name    string
		enabled bool
		set     string
		flags   []string
		want    []string
		reject  bool
	}{
		{name: "disabled", set: `["local-tenant"]`},
		{name: "subject-only", enabled: true},
		{name: "explicit-subject-only", enabled: true, set: `"subject-only"`},
		{name: "canary", enabled: true, set: `["local-tenant"]`, want: []string{"local-tenant"}},
		{name: "nonboolean-enabled", flags: []string{"--set-string", "config.codeAdminCLIEnabled=false"}, reject: true},
		{name: "null-percent", enabled: true, flags: []string{"--set-json", "config.codeAdminCLIRolloutPercent=null"}, reject: true},
		{name: "string-percent", enabled: true, flags: []string{"--set-string", "config.codeAdminCLIRolloutPercent=100"}, reject: true},
		{name: "empty", enabled: true, set: "[]", reject: true},
		{name: "null", enabled: true, set: "null", reject: true},
		{name: "unknown-mode", enabled: true, set: `"other"`, reject: true},
		{name: "duplicate", enabled: true, set: `["apps","apps"]`, reject: true},
		{name: "wildcard", enabled: true, set: `["apps-*"]`, reject: true},
		{name: "number", enabled: true, set: "[123]", reject: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"template", "cli-contract", "../../helm/tikti", "--show-only", "templates/configmap.yaml"}
			if tc.enabled {
				args = append(args, "--set", "config.codeAdminCLIEnabled=true")
			}
			if tc.set != "" {
				args = append(args, "--set-json", "config.codeAdminCLIAllowedTenants="+tc.set)
			}
			args = append(args, tc.flags...)
			raw, err := exec.Command("helm", args...).Output()
			if tc.reject {
				if err == nil {
					t.Fatal("chart accepted malformed enrollment")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var rendered struct {
				Data map[string]string `yaml:"data"`
			}
			if err := yaml.Unmarshal(raw, &rendered); err != nil {
				t.Fatal(err)
			}
			var cfg Config
			if err := yaml.Unmarshal([]byte(rendered.Data["tikti.yaml"]), &cfg); err != nil {
				t.Fatal(err)
			}
			if cfg.CodeAdminCLIEnabled != tc.enabled || !slices.Equal(cfg.CodeAdminCLIAllowedTenants, tc.want) || (cfg.CodeAdminCLIAllowedTenants == nil) != (tc.want == nil) {
				t.Fatal("chart rendered the wrong CLI enrollment")
			}
		})
	}
}
