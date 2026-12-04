package credential

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/giantswarm/credential-api/client"
)

func validateFields(fields Fields) error {
	if fields.Type != "object" || fields.AdditionalProperties || len(fields.Properties) == 0 || len(fields.Properties) > 16 {
		return errMalformedRequest
	}
	seen := map[string]bool{}
	for _, name := range fields.Required {
		if _, ok := fields.Properties[name]; !ok || seen[name] {
			return errMalformedRequest
		}
		seen[name] = true
	}
	for name, field := range fields.Properties {
		if len(validation.IsConfigMapKey(name)) > 0 || !field.WriteOnly || field.MinLength < 0 || field.MaxLength < 0 || field.MaxLength > 64*1024 || (field.MaxLength > 0 && field.MinLength > field.MaxLength) || len(field.Title) > 256 || len(field.Description) > 2048 || len(field.Enum) > 64 {
			return errMalformedRequest
		}
		if !slices.Contains([]string{fieldTypeString, fieldTypeFile, fieldTypeNumber, fieldTypeInteger, fieldTypeBoolean}, field.Type) {
			return errMalformedRequest
		}
		if field.Format != "" && (field.Type != fieldTypeFile || field.Format != client.FormatGoogleServiceAccount) {
			return errMalformedRequest
		}
		if field.Minimum != nil && field.Maximum != nil && *field.Minimum > *field.Maximum {
			return errMalformedRequest
		}
		if field.Type != fieldTypeString && field.Type != fieldTypeFile && (field.MinLength != 0 || field.MaxLength != 0 || len(field.Enum) != 0) {
			return errMalformedRequest
		}
		if field.Type != fieldTypeNumber && field.Type != fieldTypeInteger && (field.Minimum != nil || field.Maximum != nil) {
			return errMalformedRequest
		}
	}
	return nil
}

func fieldValues(fields Fields, values map[string]json.RawMessage) (map[string][]byte, error) {
	for _, name := range fields.Required {
		if raw, ok := values[name]; !ok || string(raw) == jsonNull || string(raw) == `""` {
			return nil, errMalformedRequest
		}
	}
	data := make(map[string][]byte, len(values))
	for name, raw := range values {
		field, ok := fields.Properties[name]
		if !ok {
			return nil, errMalformedRequest
		}
		var value string
		switch field.Type {
		case fieldTypeString, fieldTypeFile:
			if string(raw) == jsonNull || json.Unmarshal(raw, &value) != nil || len(value) > 64*1024 || !utf8.ValidString(value) {
				return nil, errMalformedRequest
			}
			length := utf8.RuneCountInString(value)
			if length < field.MinLength || (field.MaxLength > 0 && length > field.MaxLength) || (len(field.Enum) > 0 && !slices.Contains(field.Enum, value)) {
				return nil, errMalformedRequest
			}
			if field.Format == client.FormatGoogleServiceAccount && !validGoogleCredential(value) {
				return nil, errMalformedRequest
			}
		case fieldTypeBoolean:
			var boolean bool
			if string(raw) == jsonNull || json.Unmarshal(raw, &boolean) != nil {
				return nil, errMalformedRequest
			}
			value = strconv.FormatBool(boolean)
		case fieldTypeNumber, fieldTypeInteger:
			number, ok := numberValue(field, raw)
			if !ok {
				return nil, errMalformedRequest
			}
			value = number
		default:
			return nil, errMalformedRequest
		}
		data[name] = []byte(value)
	}
	if len(data) == 0 {
		return nil, errMalformedRequest
	}
	return data, nil
}

func validGoogleCredential(raw string) bool {
	var key struct {
		Type        string `json:"type"`
		ProjectID   string `json:"project_id"`
		ClientEmail string `json:"client_email"`
		PrivateKey  string `json:"private_key"`
		TokenURI    string `json:"token_uri"`
	}
	if len(raw) > 64*1024 || json.Unmarshal([]byte(raw), &key) != nil || key.Type != "service_account" || key.ProjectID == "" || key.ClientEmail == "" {
		return false
	}
	if key.TokenURI != "" {
		endpoint, err := url.Parse(key.TokenURI)
		if err != nil || endpoint.Scheme != httpsScheme || endpoint.Host != "oauth2.googleapis.com" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.Path != "/token" {
			return false
		}
	}
	block, rest := pem.Decode([]byte(key.PrivateKey))
	if block == nil || strings.TrimSpace(string(rest)) != "" || block.Type != "PRIVATE KEY" {
		return false
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return false
	}
	privateKey, ok := parsed.(*rsa.PrivateKey)
	return ok && privateKey.Validate() == nil
}

var (
	integerPattern = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)
	numberPattern  = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)
)

// numberValue keeps the decimal text the person typed, exactly. A JSON number is accepted, and so
// is a JSON string holding one, because a browser's Number would round large or precise values.
// Limits are compared without converting through float64.
func numberValue(field Field, raw json.RawMessage) (string, bool) {
	text := string(raw)
	if strings.HasPrefix(text, `"`) && json.Unmarshal(raw, &text) != nil {
		return "", false
	}
	pattern := numberPattern
	if field.Type == fieldTypeInteger {
		pattern = integerPattern
	}
	if len(text) > 64 || !pattern.MatchString(text) {
		return "", false
	}
	number, _, err := big.ParseFloat(text, 10, 256, big.ToNearestEven)
	if err != nil {
		return "", false
	}
	if field.Minimum != nil && number.Cmp(new(big.Float).SetFloat64(*field.Minimum)) < 0 {
		return "", false
	}
	if field.Maximum != nil && number.Cmp(new(big.Float).SetFloat64(*field.Maximum)) > 0 {
		return "", false
	}
	return text, true
}
