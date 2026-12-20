package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUserDeleteSendsTheCurrentPassword(t *testing.T) {
	originalReader := readCurrentPassword
	t.Cleanup(func() { readCurrentPassword = originalReader })
	var fromStdin bool
	readCurrentPassword = func(stdin bool) (string, error) {
		fromStdin = stdin
		return "current pass phrase", nil
	}
	var body map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.URL.Path != "/v1/accounts/delete" || request.Header.Get("X-API-Key") != "api-key" {
			t.Errorf("request = %s %s %v", request.Method, request.URL.Path, request.Header)
		}
		_ = json.NewDecoder(request.Body).Decode(&body)
		response.Header().Set("Content-Type", "application/json")
		_, _ = response.Write([]byte(`{"kind":"identitytoolkit#DeleteAccountResponse"}`))
	}))
	defer server.Close()
	originalProfile := loadProfileFunc
	loadProfileFunc = func(string) (*profileEntry, error) {
		return &profileEntry{BaseURL: server.URL, ApiKey: "api-key", IdToken: "id-token"}, nil
	}
	t.Cleanup(func() { loadProfileFunc = originalProfile })

	profile, outputJSON := "", true
	command := userCmd(&profile, &outputJSON)
	command.SetArgs([]string{"delete", "--confirm", "--current-password-stdin"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if !fromStdin || body["idToken"] != "id-token" || body["currentPassword"] != "current pass phrase" {
		t.Fatalf("delete request = %v (stdin %v)", body, fromStdin)
	}

	readCurrentPassword = func(bool) (string, error) { return "", errors.New("current password is required") }
	body = nil
	command = userCmd(&profile, &outputJSON)
	command.SetArgs([]string{"delete", "--confirm"})
	if err := command.Execute(); err == nil || body != nil {
		t.Fatalf("without the password the CLI must stop before calling the server: %v %v", err, body)
	}
}
