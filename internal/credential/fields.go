package credential

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	// mediaTypeJSON is the only contentMediaType a file field takes.
	mediaTypeJSON = "application/json"
	// maxContentSchemaBytes bounds a field's contentSchema.
	maxContentSchemaBytes = 16 << 10
	// contentSchemaURL names a field's contentSchema while it compiles; nothing is loaded from it.
	contentSchemaURL = "https://credential-api.invalid/content-schema.json"
)

// errSchemaReference refuses every reference to a document outside the contentSchema itself.
var errSchemaReference = errors.New("contentSchema may not load other documents")

type denyExternalSchemaLoader struct{}

func (denyExternalSchemaLoader) Load(string) (any, error) { return nil, errSchemaReference }

// compileContentSchema compiles JSON Schema 2020-12 without loading external documents.
func compileContentSchema(raw json.RawMessage) (*jsonschema.Schema, error) {
	if len(raw) > maxContentSchemaBytes {
		return nil, errMalformedRequest
	}
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, errMalformedRequest
	}
	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft2020)
	compiler.UseLoader(denyExternalSchemaLoader{})
	if err := compiler.AddResource(contentSchemaURL, document); err != nil {
		return nil, errMalformedRequest
	}
	schema, err := compiler.Compile(contentSchemaURL)
	if err != nil || schema.DraftVersion != 2020 {
		return nil, errMalformedRequest
	}
	return schema, nil
}

// validContent reports whether a file's content matches the field's content vocabulary: JSON for
// application/json, and the contentSchema when there is one.
func validContent(field Field, content string) bool {
	if field.ContentMediaType == "" {
		return true
	}
	document, err := jsonschema.UnmarshalJSON(strings.NewReader(content))
	if err != nil {
		return false
	}
	if len(field.ContentSchema) == 0 {
		return true
	}
	schema, err := compileContentSchema(field.ContentSchema)
	return err == nil && schema.Validate(document) == nil
}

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
		if field.ContentMediaType != "" && (field.Type != fieldTypeFile || field.ContentMediaType != mediaTypeJSON) {
			return errMalformedRequest
		}
		if len(field.ContentSchema) > 0 {
			if field.ContentMediaType != mediaTypeJSON {
				return errMalformedRequest
			}
			if _, err := compileContentSchema(field.ContentSchema); err != nil {
				return err
			}
		}
		if field.Minimum != nil && field.Maximum != nil && *field.Minimum > *field.Maximum {
			return errMalformedRequest
		}
		if field.Type != fieldTypeString && field.Type != fieldTypeFile && (field.MinLength != 0 || field.MaxLength != 0 || len(field.Enum) != 0) {
			return errMalformedRequest
		}
		if field.Type == fieldTypeFile && len(field.Enum) != 0 {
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
			if field.Type == fieldTypeFile && !validContent(field, value) {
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
