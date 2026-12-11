package main

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/spf13/cobra"
)

// partnerKeyCmd manages partner API keys (docs/iam/00-partner-api-keys.md).
// It is named partner-key because "apikey" configures the CLI profile.
func partnerKeyCmd(profileName *string, outputJSON *bool) *cobra.Command {
	var tenant, name, description, audience, scopes, cidrs string
	var ttlDays, overlapSeconds int
	cmd := &cobra.Command{Use: "partner-key", Short: "Partner API key administration"}

	admin := func(method, suffix string, body any) error {
		prof, err := loadProfile(*profileName)
		if err != nil {
			return err
		}
		if tenant == "" {
			tenant = prof.TenantId
		}
		if tenant == "" {
			return errors.New("tenant id required")
		}
		token, err := tenantAdministrationAccessToken(prof)
		if err != nil {
			return err
		}
		resp, err := doJSONWithAPIKey(method, prof.BaseURL+"/v1/admin/tenants/"+url.PathEscape(tenant)+"/api-keys"+suffix, token, prof.ApiKey, body)
		if err != nil {
			return err
		}
		return printResult(*outputJSON, resp)
	}

	create := &cobra.Command{
		Use:   "create",
		Short: "Create a partner key (the credential is shown once)",
		RunE: func(cmd *cobra.Command, args []string) error {
			return admin(http.MethodPost, "", map[string]any{
				"name": name, "description": description, "audience": audience,
				"scopes": splitCSV(scopes), "allowedCidrs": splitCSV(cidrs), "ttlDays": ttlDays,
			})
		},
	}
	create.Flags().StringVar(&name, "name", "", "Display name")
	create.Flags().StringVar(&description, "description", "", "Description")
	create.Flags().StringVar(&audience, "audience", "", "Target client (resource server) id")
	create.Flags().StringVar(&scopes, "scopes", "", "Comma-separated scopes")
	create.Flags().StringVar(&cidrs, "allowed-cidrs", "", "Comma-separated source CIDRs")
	create.Flags().IntVar(&ttlDays, "ttl-days", 90, "Key lifetime in days")

	list := &cobra.Command{Use: "list", Short: "List partner keys", RunE: func(cmd *cobra.Command, args []string) error {
		return admin(http.MethodGet, "", nil)
	}}
	get := &cobra.Command{Use: "get <keyId>", Short: "Show a partner key", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		return admin(http.MethodGet, "/"+url.PathEscape(args[0]), nil)
	}}
	rotate := &cobra.Command{Use: "rotate <keyId>", Short: "Rotate a partner key secret", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		return admin(http.MethodPost, "/"+url.PathEscape(args[0])+"/rotate", map[string]any{"overlapSeconds": overlapSeconds})
	}}
	rotate.Flags().IntVar(&overlapSeconds, "overlap-seconds", 86400, "How long the previous secret stays valid")
	revoke := &cobra.Command{Use: "revoke <keyId>", Short: "Revoke a partner key", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		return admin(http.MethodDelete, "/"+url.PathEscape(args[0]), nil)
	}}
	for _, sub := range []*cobra.Command{create, list, get, rotate, revoke} {
		sub.Flags().StringVar(&tenant, "tenant", "", "Tenant id")
		cmd.AddCommand(sub)
	}
	return cmd
}
