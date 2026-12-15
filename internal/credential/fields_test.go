package credential

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFieldLimits(t *testing.T) {
	fields := Fields{Type: "object", Properties: map[string]Field{"secret": {Type: "string", WriteOnly: true, MinLength: 1, MaxLength: 32}, "enabled": {Type: "boolean", WriteOnly: true}, "count": {Type: "integer", WriteOnly: true, Minimum: new(float64(0)), Maximum: new(float64(5))}}, Required: []string{"secret"}}
	require.NoError(t, validateFields(fields))
	for _, values := range []map[string]json.RawMessage{
		{}, {"secret": json.RawMessage(`null`)}, {"secret": json.RawMessage(`""`)},
		{"secret": json.RawMessage(`"` + strings.Repeat("x", 33) + `"`)},
		{"secret": json.RawMessage(`"value"`), "unknown": json.RawMessage(`"value"`)},
		{"secret": json.RawMessage(`"value"`), "enabled": json.RawMessage(`null`)},
		{"secret": json.RawMessage(`"value"`), "count": json.RawMessage(`1.5`)},
		{"secret": json.RawMessage(`"value"`), "count": json.RawMessage(`6`)},
	} {
		_, err := fieldValues(fields, values)
		require.ErrorIs(t, err, errMalformedRequest)
	}
	data, err := fieldValues(fields, map[string]json.RawMessage{"secret": json.RawMessage(`"value"`), "enabled": json.RawMessage(`false`), "count": json.RawMessage(`2`)})
	require.NoError(t, err)
	require.Equal(t, []byte("false"), data["enabled"])
}

func TestJSONFileContentChecksSyntaxAndPreservesTheUpload(t *testing.T) {
	fields := Fields{Type: "object", Properties: map[string]Field{"key": {Type: fieldTypeString, WriteOnly: true, ContentMediaType: mediaTypeJSON}}, Required: []string{"key"}}
	require.NoError(t, validateFields(fields))
	file := func(content string) map[string]json.RawMessage {
		encoded, err := json.Marshal(content)
		require.NoError(t, err)
		return map[string]json.RawMessage{"key": encoded}
	}
	for _, content := range []string{` { "type": "anything", "key": "synthetic" } `, `[1, 2]`, `true`, `null`, `"value"`, `42`} {
		data, err := fieldValues(fields, file(content))
		require.NoError(t, err)
		require.Equal(t, content, string(data["key"]), "JSON syntax is checked without changing or interpreting its contents")
	}
	for name, content := range map[string]string{
		"not JSON":                   `type: service_account`,
		"JSON with trailing content": `{} {}`,
		"an unfinished value":        `{`,
		"an empty file":              ``,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := fieldValues(fields, file(content))
			require.ErrorIs(t, err, errMalformedRequest)
		})
	}

	text := Fields{Type: "object", Properties: map[string]Field{"key": {Type: fieldTypeString, WriteOnly: true, ContentMediaType: mediaTypeText}}}
	require.NoError(t, validateFields(text))
	_, err := fieldValues(text, file(`not JSON`))
	require.NoError(t, err, "a text/plain upload is taken as given")
}

func TestJSONFileContentIsBoundedInSizeAndDepth(t *testing.T) {
	fields := Fields{Type: "object", Properties: map[string]Field{"key": {Type: fieldTypeString, WriteOnly: true, ContentMediaType: mediaTypeJSON}}, Required: []string{"key"}}
	file := func(content string) map[string]json.RawMessage {
		encoded, err := json.Marshal(content)
		require.NoError(t, err)
		return map[string]json.RawMessage{"key": encoded}
	}
	largest := `"` + strings.Repeat("a", 64*1024-2) + `"`
	data, err := fieldValues(fields, file(largest))
	require.NoError(t, err, "a file of 64 KiB")
	require.Len(t, data["key"], 64*1024)
	_, err = fieldValues(fields, file(`"`+strings.Repeat("a", 64*1024-1)+`"`))
	require.ErrorIs(t, err, errMalformedRequest, "a file above 64 KiB")

	nested := strings.Repeat("[", 100) + strings.Repeat("]", 100)
	data, err = fieldValues(fields, file(nested))
	require.NoError(t, err)
	require.Equal(t, nested, string(data["key"]))
	for name, content := range map[string]string{
		"nesting that fills the size limit": strings.Repeat("[", 32*1024) + strings.Repeat("]", 32*1024),
		"unclosed nesting":                  strings.Repeat(`{"a":`, 12*1024),
		"nesting closed by the wrong kind":  strings.Repeat("[", 1024) + strings.Repeat("}", 1024),
	} {
		t.Run(name, func(t *testing.T) {
			require.LessOrEqual(t, len(content), 64*1024)
			_, err := fieldValues(fields, file(content))
			require.ErrorIs(t, err, errMalformedRequest)
		})
	}
}

func TestUploadMediaTypeAndEnumerationBoundaries(t *testing.T) {
	for name, field := range map[string]Field{
		"a media type on a number": {Type: fieldTypeNumber, WriteOnly: true, ContentMediaType: mediaTypeJSON},
		"another media type":       {Type: fieldTypeString, WriteOnly: true, ContentMediaType: "application/octet-stream"},
		"an enum on an upload":     {Type: fieldTypeString, WriteOnly: true, ContentMediaType: mediaTypeJSON, Enum: []string{"{}"}},
		"the former file type":     {Type: "file", WriteOnly: true, ContentMediaType: mediaTypeJSON},
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, validateFields(Fields{Type: "object", Properties: map[string]Field{"value": field}}), errMalformedRequest)
		})
	}
}

func TestOriginAndSchemaBoundaries(t *testing.T) {
	for _, origin := range []string{"http://credentials.example.test", "https://{host}.example.test", "https://credentials.example.test/path", "https://user:password@credentials.example.test", "https://credentials.example.test?other=host", "https://credentials.example.test#fragment", "https://Credentials.example.test", "https://credentials.example.test:443", "https://credentials.example.test:", "https://credentials.example.test/", "https://credentials.example.test?"} {
		require.False(t, validOrigin(origin), origin)
	}
	require.True(t, validOrigin("https://credentials.example.test"))
	require.True(t, validOrigin("https://credentials.example.test:8443"))
	require.True(t, validIssuer("https://issuer.example.test/dex"))
	for _, field := range []Field{{Type: "object", WriteOnly: true}, {Type: "string"}, {Type: fieldTypeString, WriteOnly: true, ContentMediaType: "unknown"}, {Type: "number", WriteOnly: true, MinLength: 1}} {
		require.ErrorIs(t, validateFields(Fields{Type: "object", Properties: map[string]Field{"value": field}}), errMalformedRequest)
	}
}

func TestBrowserRequiresSessionEncryption(t *testing.T) {
	browser, err := NewBrowser(&Service{}, BrowserConfig{ClientID: "credential-api", ClientSecret: "synthetic", KubernetesAudience: "kubernetes", ValkeyURL: "redis://127.0.0.1:1"})
	require.ErrorIs(t, err, errMalformedRequest)
	require.Nil(t, browser)
}

// pemPrivateKey is split so that secret scanners do not take the tests for a key.
const pemPrivateKey = "-----BEGIN " + "PRIVATE KEY-----"

func TestContentSchemaKeepsToItsKeywordsAndSize(t *testing.T) {
	field := func(schema map[string]any, mediaType string) Fields {
		return Fields{Type: "object", Properties: map[string]Field{"key": {Type: fieldTypeString, WriteOnly: true, ContentMediaType: mediaType, ContentSchema: schema}}}
	}
	accepted := map[string]any{
		"type": "object", "title": "Key", "description": "A key file", "required": []any{"type"}, "additionalProperties": true,
		"properties": map[string]any{
			"type":  map[string]any{"const": "service_account"},
			"kind":  map[string]any{"enum": []any{"a", "b"}},
			"name":  map[string]any{"type": "string", "pattern": "^[a-z]+$", "minLength": 1, "maxLength": 8},
			"$ref":  map[string]any{"type": "string"},
			"inner": map[string]any{"type": "object", "additionalProperties": false},
		},
	}
	require.NoError(t, validateFields(field(accepted, mediaTypeJSON)), "a property may be named like a keyword")
	require.NoError(t, validateFields(field(map[string]any{}, mediaTypeJSON)))

	require.ErrorIs(t, validateFields(field(accepted, mediaTypeText)), errMalformedRequest, "only a JSON upload has a schema")
	require.ErrorIs(t, validateFields(field(accepted, "")), errMalformedRequest, "only an upload has a schema")
	for name, schema := range map[string]map[string]any{
		"a reference":          {"$ref": "https://example.test/schema.json"},
		"definitions":          {"$defs": map[string]any{"a": true}},
		"a combinator":         {"anyOf": []any{true, false}},
		"a conditional":        {"if": true, "then": false},
		"a nested reference":   {"properties": map[string]any{"a": map[string]any{"$ref": "#"}}},
		"items":                {"items": true},
		"a dialect":            {"$schema": "https://json-schema.org/draft/2020-12/schema"},
		"an invalid pattern":   {"pattern": "("},
		"an invalid type":      {"type": "file"},
		"properties not a map": {"properties": []any{}},
		"a larger schema":      {"description": strings.Repeat("x", contentSchemaLimit)},
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, validateFields(field(schema, mediaTypeJSON)), errMalformedRequest)
		})
	}
}

func TestContentSchemaChecksTheUploadWithoutQuotingIt(t *testing.T) {
	fields := Fields{Type: "object", Properties: map[string]Field{"key": {Type: fieldTypeString, WriteOnly: true, ContentMediaType: mediaTypeJSON, ContentSchema: map[string]any{
		"type": "object", "required": []any{"type", "private_key"},
		"properties": map[string]any{"type": map[string]any{"const": "service_account"}, "private_key": map[string]any{"type": "string", "pattern": "^" + pemPrivateKey}},
	}}}, Required: []string{"key"}}
	require.NoError(t, validateFields(fields))
	file := func(content string) map[string]json.RawMessage {
		encoded, err := json.Marshal(content)
		require.NoError(t, err)
		return map[string]json.RawMessage{"key": encoded}
	}
	matching := ` {"type": "service_account", "private_key": "` + pemPrivateKey + `synthetic", "extra": 1} `
	data, err := fieldValues(fields, file(matching))
	require.NoError(t, err)
	require.Equal(t, matching, string(data["key"]), "the upload is kept as given")

	sentinel := "synthetic-SENTINEL-value"
	for name, content := range map[string]string{
		"another type":    `{"type": "authorized_user", "private_key": "` + pemPrivateKey + sentinel + `"}`,
		"a missing key":   `{"type": "service_account", "client_email": "` + sentinel + `"}`,
		"another pattern": `{"type": "service_account", "private_key": "` + sentinel + `"}`,
		"not an object":   `"` + sentinel + `"`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := fieldValues(fields, file(content))
			require.ErrorIs(t, err, errContentMismatch)
			require.NotContains(t, err.Error(), sentinel)
		})
	}
	_, err = fieldValues(fields, file(`{`))
	require.ErrorIs(t, err, errMalformedRequest, "the JSON syntax check comes first")
}
