package scim

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
)

// applyUserOperation applies one PATCH operation to a user (the subset
// emitted by Entra ID and Okta).
func applyUserOperation(user *User, operation PatchOperation) error {
	op := strings.ToLower(strings.TrimSpace(operation.Op))
	if op != "add" && op != "replace" && op != "remove" {
		return errBadRequest("invalidSyntax", "unsupported PATCH op")
	}
	path := strings.TrimSpace(operation.Path)
	if path == "" {
		if op == "remove" {
			return errBadRequest("noTarget", "remove requires a path")
		}
		attributes, ok := operation.Value.(map[string]any)
		if !ok {
			return errBadRequest("invalidValue", "PATCH without path requires an object value")
		}
		for key, value := range attributes {
			if err := setUserAttribute(user, op, key, value); err != nil {
				return err
			}
		}
		return nil
	}
	return setUserAttribute(user, op, path, operation.Value)
}

func setUserAttribute(user *User, op, path string, value any) error {
	lowered := strings.ToLower(path)
	switch {
	case lowered == "active":
		if op == "remove" {
			return errBadRequest("mutability", "active cannot be removed")
		}
		active, ok := boolValue(value)
		if !ok {
			return errBadRequest("invalidValue", "active must be a boolean")
		}
		user.Active = &active
	case lowered == "displayname":
		user.DisplayName = stringValue(op, value)
	case lowered == "externalid":
		user.ExternalID = stringValue(op, value)
	case lowered == "username":
		if op == "remove" || !strings.EqualFold(stringValue(op, value), user.UserName) {
			return errBadRequest("mutability", "userName is bound to the SAML NameID and cannot change")
		}
	case lowered == "name":
		name := &Name{}
		if op != "remove" {
			if err := remarshal(value, name); err != nil {
				return errBadRequest("invalidValue", "invalid name")
			}
		}
		user.Name = name
	case strings.HasPrefix(lowered, "name."):
		if user.Name == nil {
			user.Name = &Name{}
		}
		text := stringValue(op, value)
		switch strings.TrimPrefix(lowered, "name.") {
		case "givenname":
			user.Name.GivenName = text
		case "familyname":
			user.Name.FamilyName = text
		case "formatted":
			user.Name.Formatted = text
		default:
			return errBadRequest("invalidPath", "unsupported name attribute")
		}
	case lowered == "emails":
		if op == "remove" {
			user.Emails = nil
			return nil
		}
		var emails []Email
		if err := remarshal(value, &emails); err != nil {
			return errBadRequest("invalidValue", "invalid emails")
		}
		if op == "add" {
			user.Emails = append(user.Emails, emails...)
		} else {
			user.Emails = emails
		}
	case strings.HasPrefix(lowered, "emails[") && strings.HasSuffix(lowered, "].value"):
		// emails[type eq "work"].value
		filter, err := ParseFilter(path[len("emails["):len(path)-len("].value")], "type")
		if err != nil || filter == nil {
			return errBadRequest("invalidPath", "unsupported emails filter")
		}
		text := stringValue(op, value)
		index := slices.IndexFunc(user.Emails, func(email Email) bool { return strings.EqualFold(email.Type, filter.Value) })
		switch {
		case op == "remove" && index >= 0:
			user.Emails = slices.Delete(user.Emails, index, index+1)
		case index >= 0:
			user.Emails[index].Value = text
		case op != "remove":
			user.Emails = append(user.Emails, Email{Value: text, Type: filter.Value, Primary: len(user.Emails) == 0})
		}
	default:
		return errBadRequest("invalidPath", "unsupported attribute "+path)
	}
	return nil
}

// applyGroupOperation applies one PATCH operation to a group.
func applyGroupOperation(group *Group, operation PatchOperation) error {
	op := strings.ToLower(strings.TrimSpace(operation.Op))
	path := strings.TrimSpace(operation.Path)
	lowered := strings.ToLower(path)
	switch {
	case op != "add" && op != "replace" && op != "remove":
		return errBadRequest("invalidSyntax", "unsupported PATCH op")
	case path == "":
		attributes, ok := operation.Value.(map[string]any)
		if !ok || op == "remove" {
			return errBadRequest("invalidValue", "PATCH without path requires an object value")
		}
		for key, value := range attributes {
			if err := applyGroupOperation(group, PatchOperation{Op: op, Path: key, Value: value}); err != nil {
				return err
			}
		}
	case lowered == "displayname":
		if op == "remove" {
			return errBadRequest("mutability", "displayName is required")
		}
		group.DisplayName = stringValue(op, value(operation))
	case lowered == "externalid":
		group.ExternalID = stringValue(op, value(operation))
	case lowered == "members":
		var members []Ref
		if operation.Value != nil {
			if err := remarshal(operation.Value, &members); err != nil {
				return errBadRequest("invalidValue", "invalid members")
			}
		}
		switch op {
		case "add":
			group.Members = append(group.Members, members...)
		case "replace":
			group.Members = members
		case "remove":
			if len(members) == 0 {
				group.Members = nil
			}
			for _, member := range members {
				group.Members = slices.DeleteFunc(group.Members, func(existing Ref) bool { return existing.Value == member.Value })
			}
		}
	case strings.HasPrefix(lowered, "members[") && strings.HasSuffix(lowered, "]") && op == "remove":
		filter, err := ParseFilter(path[len("members["):len(path)-1], "value")
		if err != nil || filter == nil {
			return errBadRequest("invalidPath", "unsupported members filter")
		}
		group.Members = slices.DeleteFunc(group.Members, func(existing Ref) bool { return existing.Value == filter.Value })
	default:
		return errBadRequest("invalidPath", "unsupported attribute "+path)
	}
	return nil
}

func value(operation PatchOperation) any { return operation.Value }

func stringValue(op string, value any) string {
	if op == "remove" || value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return text
	}
	return ""
}

// boolValue accepts JSON booleans and the "True"/"False" strings Entra ID sends.
func boolValue(value any) (bool, bool) {
	switch typed := value.(type) {
	case bool:
		return typed, true
	case string:
		parsed, err := strconv.ParseBool(strings.ToLower(typed))
		return parsed, err == nil
	}
	return false, false
}

func remarshal(in, out any) error {
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}
