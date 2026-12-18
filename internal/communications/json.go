package communications

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
)

var errJSON = errors.New("invalid communications authority JSON")

// decodeStrict accepts exactly the typed schema: no unknown or duplicate keys,
// no case aliases, no trailing values and bounded nesting. A pointer field
// accepts null. Adapted from managedlogs.Decode, with pointer support.
func decodeStrict(raw []byte, destination any) error {
	t := reflect.TypeOf(destination)
	if len(raw) == 0 || len(raw) > maxResponseBytes || t == nil || t.Kind() != reflect.Pointer || reflect.ValueOf(destination).IsNil() {
		return errJSON
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if shape(decoder, t.Elem(), 0) != nil {
		return errJSON
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errJSON
	}
	decoder = json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(destination) != nil {
		return errJSON
	}
	return nil
}

func shape(decoder *json.Decoder, t reflect.Type, depth int) error {
	if depth > 8 {
		return errJSON
	}
	token, err := decoder.Token()
	if err != nil {
		return errJSON
	}
	if t.Kind() == reflect.Pointer {
		if token == nil {
			return nil
		}
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		if token != json.Delim('{') {
			return errJSON
		}
		fields := map[string]reflect.Type{}
		for i := 0; i < t.NumField(); i++ {
			field := t.Field(i)
			fields[strings.Split(field.Tag.Get("json"), ",")[0]] = field.Type
		}
		seen := map[string]bool{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			key, ok := keyToken.(string)
			if err != nil || !ok || seen[key] || fields[key] == nil {
				return errJSON
			}
			seen[key] = true
			if shape(decoder, fields[key], depth+1) != nil {
				return errJSON
			}
		}
		if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
			return errJSON
		}
		return nil
	case reflect.Slice:
		if token == nil {
			return nil
		}
		if token != json.Delim('[') {
			return errJSON
		}
		count := 0
		for decoder.More() {
			count++
			if count > 16 || shape(decoder, t.Elem(), depth+1) != nil {
				return errJSON
			}
		}
		if end, err := decoder.Token(); err != nil || end != json.Delim(']') {
			return errJSON
		}
		return nil
	default:
		if _, complex := token.(json.Delim); complex {
			return errJSON
		}
		return nil
	}
}
