package credential

import (
	"bytes"
	"encoding/json"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"k8s.io/apimachinery/pkg/util/validation"
)

// Media types of a string field whose value is a document the person uploads as a file
// (JSON Schema 2020-12 validation, section 8.4: contentMediaType).
const (
	mediaTypeJSON = "application/json"
	mediaTypeText = "text/plain"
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
		if !slices.Contains([]string{fieldTypeString, fieldTypeNumber, fieldTypeInteger, fieldTypeBoolean}, field.Type) {
			return errMalformedRequest
		}
		if field.ContentMediaType != "" && (field.Type != fieldTypeString || !slices.Contains([]string{mediaTypeJSON, mediaTypeText}, field.ContentMediaType) || len(field.Enum) != 0) {
			return errMalformedRequest
		}
		if field.ContentSchema != nil {
			if field.ContentMediaType != mediaTypeJSON {
				return errMalformedRequest
			}
			if _, err := compileContentSchema(field.ContentSchema); err != nil {
				return errMalformedRequest
			}
		}
		if field.Minimum != nil && field.Maximum != nil && *field.Minimum > *field.Maximum {
			return errMalformedRequest
		}
		if field.Type != fieldTypeString && (field.MinLength != 0 || field.MaxLength != 0 || len(field.Enum) != 0) {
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
		case fieldTypeString:
			if string(raw) == jsonNull || json.Unmarshal(raw, &value) != nil || len(value) > 64*1024 || !utf8.ValidString(value) {
				return nil, errMalformedRequest
			}
			length := utf8.RuneCountInString(value)
			if length < field.MinLength || (field.MaxLength > 0 && length > field.MaxLength) || (len(field.Enum) > 0 && !slices.Contains(field.Enum, value)) {
				return nil, errMalformedRequest
			}
			if field.ContentMediaType == mediaTypeJSON && !json.Valid([]byte(value)) {
				return nil, errMalformedRequest
			}
			if field.ContentSchema != nil {
				if err := assertContent(field.ContentSchema, value); err != nil {
					return nil, err
				}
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

// contentSchemaLimit bounds a contentSchema's JSON encoding.
const contentSchemaLimit = 16 * 1024

// contentSchemaURL names a contentSchema while it compiles; nothing is loaded from it.
const contentSchemaURL = "urn:credential-api:content-schema"

// contentSchemaKeywords are the keywords a contentSchema may use. Without references, combinators
// or conditionals, an instance location is evaluated against each subschema at most once, so a
// check's work is bounded by the sizes of the schema and the upload.
var contentSchemaKeywords = map[string]bool{
	"type": true, "properties": true, "required": true, "additionalProperties": true,
	"const": true, "enum": true, "pattern": true, "minLength": true, "maxLength": true,
	"title": true, "description": true,
}

// usesContentSchemaKeywords reports whether schema, a boolean or an object schema, and its
// subschemas use only contentSchemaKeywords.
func usesContentSchemaKeywords(schema any) bool {
	switch schema := schema.(type) {
	case bool:
		return true
	case map[string]any:
		for keyword, value := range schema {
			if !contentSchemaKeywords[keyword] {
				return false
			}
			switch keyword {
			case "properties":
				properties, ok := value.(map[string]any)
				if !ok {
					return false
				}
				for _, subschema := range properties {
					if !usesContentSchemaKeywords(subschema) {
						return false
					}
				}
			case "additionalProperties":
				if !usesContentSchemaKeywords(value) {
					return false
				}
			}
		}
		return true
	}
	return false
}

// noDocuments loads nothing: a contentSchema is one document, with no references to resolve.
type noDocuments struct{}

func (noDocuments) Load(url string) (any, error) { return nil, errMalformedRequest }

func compileContentSchema(schema map[string]any) (*jsonschema.Schema, error) {
	encoded, err := json.Marshal(schema)
	if err != nil || len(encoded) > contentSchemaLimit {
		return nil, errMalformedRequest
	}
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(encoded))
	if err != nil {
		return nil, errMalformedRequest
	}
	if !usesContentSchemaKeywords(document) {
		return nil, errMalformedRequest
	}
	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft2020)
	compiler.UseLoader(noDocuments{})
	if err := compiler.AddResource(contentSchemaURL, document); err != nil {
		return nil, err
	}
	return compiler.Compile(contentSchemaURL)
}

// assertContent checks an uploaded JSON document against its field's contentSchema. The
// validator's own error may quote the document, so only errContentMismatch is returned.
func assertContent(schema map[string]any, value string) error {
	compiled, err := compileContentSchema(schema)
	if err != nil {
		return errMalformedRequest
	}
	document, err := jsonschema.UnmarshalJSON(strings.NewReader(value))
	if err != nil {
		return errMalformedRequest
	}
	if compiled.Validate(document) != nil {
		return errContentMismatch
	}
	return nil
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
