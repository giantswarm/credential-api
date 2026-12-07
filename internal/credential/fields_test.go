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
