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

// serviceAccountSchema is the kind of contentSchema a manager sends for a JSON key file.
const serviceAccountSchema = `{"type":"object","required":["type","client_email","private_key"],"properties":{"type":{"const":"service_account"},"client_email":{"type":"string","pattern":"@"},"private_key":{"type":"string","minLength":1},"token_uri":{"const":"https://oauth2.example.test/token"}}}`

func TestFileContentMatchesItsContentSchema(t *testing.T) {
	fields := Fields{Type: "object", Properties: map[string]Field{"key": {Type: fieldTypeFile, WriteOnly: true, ContentMediaType: mediaTypeJSON, ContentSchema: json.RawMessage(serviceAccountSchema)}}, Required: []string{"key"}}
	require.NoError(t, validateFields(fields))
	file := func(content string) map[string]json.RawMessage {
		encoded, err := json.Marshal(content)
		require.NoError(t, err)
		return map[string]json.RawMessage{"key": encoded}
	}
	data, err := fieldValues(fields, file(`{"type":"service_account","client_email":"a@example.test","private_key":"synthetic","token_uri":"https://oauth2.example.test/token"}`))
	require.NoError(t, err)
	require.Contains(t, string(data["key"]), "service_account", "the file is kept as uploaded")
	for name, content := range map[string]string{
		"not JSON":                   `type: service_account`,
		"JSON with trailing content": `{"type":"service_account","client_email":"a@example.test","private_key":"k"} {}`,
		"a missing property":         `{"type":"service_account","client_email":"a@example.test"}`,
		"another constant":           `{"type":"user","client_email":"a@example.test","private_key":"k"}`,
		"another token endpoint":     `{"type":"service_account","client_email":"a@example.test","private_key":"k","token_uri":"https://evil.example.test/token"}`,
		"another JSON type":          `["service_account"]`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := fieldValues(fields, file(content))
			require.ErrorIs(t, err, errMalformedRequest)
		})
	}

	jsonOnly := Fields{Type: "object", Properties: map[string]Field{"key": {Type: fieldTypeFile, WriteOnly: true, ContentMediaType: mediaTypeJSON}}}
	require.NoError(t, validateFields(jsonOnly))
	_, err = fieldValues(jsonOnly, file(`[1, 2]`))
	require.NoError(t, err, "without contentSchema any JSON is taken")
	_, err = fieldValues(jsonOnly, file(`{`))
	require.ErrorIs(t, err, errMalformedRequest)
	plain := Fields{Type: "object", Properties: map[string]Field{"key": {Type: fieldTypeFile, WriteOnly: true}}}
	_, err = fieldValues(plain, file(`not JSON`))
	require.NoError(t, err, "a file without a media type is taken as given")
}

func TestContentVocabularyIsRefusedWhereItDoesNotApply(t *testing.T) {
	schema := json.RawMessage(`{"type":"object"}`)
	for name, field := range map[string]Field{
		"a media type on a string":        {Type: fieldTypeString, WriteOnly: true, ContentMediaType: mediaTypeJSON},
		"another media type":              {Type: fieldTypeFile, WriteOnly: true, ContentMediaType: "text/plain"},
		"a schema without its media type": {Type: fieldTypeFile, WriteOnly: true, ContentSchema: schema},
		"a schema that is not JSON":       {Type: fieldTypeFile, WriteOnly: true, ContentMediaType: mediaTypeJSON, ContentSchema: json.RawMessage(`{`)},
		"a schema that is not a schema":   {Type: fieldTypeFile, WriteOnly: true, ContentMediaType: mediaTypeJSON, ContentSchema: json.RawMessage(`"object"`)},
		"an invalid keyword value":        {Type: fieldTypeFile, WriteOnly: true, ContentMediaType: mediaTypeJSON, ContentSchema: json.RawMessage(`{"type":"widget"}`)},
		"another schema dialect":          {Type: fieldTypeFile, WriteOnly: true, ContentMediaType: mediaTypeJSON, ContentSchema: json.RawMessage(`{"$schema":"http://json-schema.org/draft-07/schema#","type":"object"}`)},
		"an enum on a file":               {Type: fieldTypeFile, WriteOnly: true, Enum: []string{"key.json"}},
		"a reference to a file":           {Type: fieldTypeFile, WriteOnly: true, ContentMediaType: mediaTypeJSON, ContentSchema: json.RawMessage(`{"$ref":"file:///etc/passwd"}`)},
		"a reference to a remote schema":  {Type: fieldTypeFile, WriteOnly: true, ContentMediaType: mediaTypeJSON, ContentSchema: json.RawMessage(`{"$ref":"https://schemas.example.test/key.json"}`)},
		"an unknown meta-schema":          {Type: fieldTypeFile, WriteOnly: true, ContentMediaType: mediaTypeJSON, ContentSchema: json.RawMessage(`{"$schema":"https://schemas.example.test/meta"}`)},
		"a schema above its size limit":   {Type: fieldTypeFile, WriteOnly: true, ContentMediaType: mediaTypeJSON, ContentSchema: json.RawMessage(`{"description":"` + strings.Repeat("x", maxContentSchemaBytes) + `"}`)},
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, validateFields(Fields{Type: "object", Properties: map[string]Field{"value": field}}), errMalformedRequest)
		})
	}
	local := Field{Type: fieldTypeFile, WriteOnly: true, ContentMediaType: mediaTypeJSON, ContentSchema: json.RawMessage(`{"$defs":{"name":{"type":"string"}},"type":"object","properties":{"name":{"$ref":"#/$defs/name"}}}`)}
	require.NoError(t, validateFields(Fields{Type: "object", Properties: map[string]Field{"value": local}}), "references inside the schema resolve")
}

func TestOriginAndSchemaBoundaries(t *testing.T) {
	for _, origin := range []string{"http://credentials.example.test", "https://{host}.example.test", "https://credentials.example.test/path", "https://user:password@credentials.example.test", "https://credentials.example.test?other=host", "https://credentials.example.test#fragment", "https://Credentials.example.test", "https://credentials.example.test:443", "https://credentials.example.test:", "https://credentials.example.test/", "https://credentials.example.test?"} {
		require.False(t, validOrigin(origin), origin)
	}
	require.True(t, validOrigin("https://credentials.example.test"))
	require.True(t, validOrigin("https://credentials.example.test:8443"))
	require.True(t, validIssuer("https://issuer.example.test/dex"))
	for _, field := range []Field{{Type: "object", WriteOnly: true}, {Type: "string"}, {Type: "file", WriteOnly: true, ContentMediaType: "unknown"}, {Type: "number", WriteOnly: true, MinLength: 1}} {
		require.ErrorIs(t, validateFields(Fields{Type: "object", Properties: map[string]Field{"value": field}}), errMalformedRequest)
	}
}

func TestBrowserRequiresSessionEncryption(t *testing.T) {
	browser, err := NewBrowser(&Service{}, BrowserConfig{ClientID: "credential-api", ClientSecret: "synthetic", KubernetesAudience: "kubernetes", ValkeyURL: "redis://127.0.0.1:1"})
	require.ErrorIs(t, err, errMalformedRequest)
	require.Nil(t, browser)
}
