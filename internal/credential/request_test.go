package credential

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/util/validation"
)

func validRequest() Create {
	return Create{ // #nosec G101 -- Secret names, not credentials.
		RequestID: "request", Person: Person{Issuer: "https://issuer.example.test", Subject: "alice"}, Namespace: "tenant", Secret: "tenant-credential-model-sonnet", Mode: modeApply, Verb: verbCreate,
		Fields:    Fields{Type: "object", Properties: map[string]Field{"key": {Type: fieldTypeString, WriteOnly: true}}, Required: []string{"key"}},
		Consumers: []Consumer{{Kind: "ModelConfig", Name: "sonnet", Destinations: []string{"provider:Anthropic"}}},
	}
}

func TestSecretNameAddsARandomSuffixOnlyToANewCredential(t *testing.T) {
	request := validRequest()
	names := map[string]bool{}
	for range 64 {
		name := secretName(request)
		stem, suffix, found := strings.Cut(strings.TrimPrefix(name, request.Secret), "-")
		require.True(t, found && stem == "", name)
		require.Len(t, suffix, suffixLength)
		require.Empty(t, strings.Trim(suffix, suffixAlphabet), "only the alphabet's characters")
		require.Empty(t, validation.IsDNS1123Subdomain(name))
		names[name] = true
	}
	require.Greater(t, len(names), 60, "every operation draws its own suffix")
	request.Verb = verbUpdate
	require.Equal(t, request.Secret, secretName(request), "an update names the existing Secret")
	request.Fields = Fields{}
	require.Equal(t, request.Secret, secretName(request), "adding destinations names the existing Secret")
}

func TestValidateCreateBoundsTheStemOfANewCredential(t *testing.T) {
	request := validRequest()
	request.Secret = strings.Repeat("a", maxStem)
	require.NoError(t, validateCreate(request))
	require.Len(t, secretName(request), validation.DNS1123SubdomainMaxLength)
	request.Secret += "a"
	require.ErrorIs(t, validateCreate(request), errMalformedRequest)
	request.Verb = verbUpdate
	require.NoError(t, validateCreate(request), "an existing Secret keeps its full name")
	request.Secret = "Not_A_Secret"
	require.ErrorIs(t, validateCreate(request), errMalformedRequest)
}

func TestValidateCreateTakesTheVerbEnum(t *testing.T) {
	for verb, valid := range map[string]bool{verbCreate: true, verbUpdate: true, "replace": false, "add-destinations": false, "patch": false, "": false, "Create": false} {
		t.Run(verb, func(t *testing.T) {
			request := validRequest()
			request.Verb = verb
			if valid {
				require.NoError(t, validateCreate(request))
			} else {
				require.ErrorIs(t, validateCreate(request), errMalformedRequest)
			}
		})
	}
}

func TestUpdateWithoutFieldsOnlyAddsDestinations(t *testing.T) {
	request := validRequest()
	request.Verb = verbUpdate
	require.True(t, request.replacesSecret())
	require.False(t, request.addsDestinations())
	require.False(t, request.createsSecret())
	request.Fields = Fields{}
	require.False(t, request.replacesSecret())
	require.True(t, request.addsDestinations())
	require.NoError(t, validateCreate(request))
	request.Consumers = nil
	require.ErrorIs(t, validateCreate(request), errMalformedRequest, "the destinations to add are required")
	request = validRequest()
	request.Fields = Fields{}
	require.ErrorIs(t, validateCreate(request), errMalformedRequest, "entering a value needs fields")
}

func TestValidateCreateTreatsDestinationsAsOpaquePrintableASCII(t *testing.T) {
	for name, test := range map[string]struct {
		consumer Consumer
		valid    bool
	}{
		"an HTTPS address":                {Consumer{Kind: "MCPServer", Name: "jira", Destinations: []string{"https://mcp.example.test/path?query"}}, true},
		"any scheme the platform chooses": {Consumer{Kind: "Anything", Name: "x", Destinations: []string{"provider:Anthropic", "endpoint:acme", "s3://bucket"}}, true},
		"the longest destination":         {Consumer{Kind: "K", Name: "x", Destinations: []string{strings.Repeat("a", maxDestination)}}, true},
		"a destination too long":          {Consumer{Kind: "K", Name: "x", Destinations: []string{strings.Repeat("a", maxDestination+1)}}, false},
		"an empty destination":            {Consumer{Kind: "K", Name: "x", Destinations: []string{""}}, false},
		"no destination":                  {Consumer{Kind: "K", Name: "x"}, false},
		"a space":                         {Consumer{Kind: "K", Name: "x", Destinations: []string{"https://a.example.test b"}}, false},
		"a tab":                           {Consumer{Kind: "K", Name: "x", Destinations: []string{"https://a.example.test\t"}}, false},
		"a newline":                       {Consumer{Kind: "K", Name: "x", Destinations: []string{"https://a.example.test\n"}}, false},
		"a control character":             {Consumer{Kind: "K", Name: "x", Destinations: []string{"https://a.example.test\x7f"}}, false},
		"a Cyrillic homograph":            {Consumer{Kind: "K", Name: "x", Destinations: []string{"https://\u0430pi.example.test"}}, false},
		"a zero-width character":          {Consumer{Kind: "K", Name: "x", Destinations: []string{"https://api.example.test\u200b"}}, false},
		"a comma":                         {Consumer{Kind: "K", Name: "x", Destinations: []string{"https://a.example.test,https://b.example.test"}}, false},
		"65 destinations":                 {Consumer{Kind: "K", Name: "x", Destinations: make([]string, 65)}, false},
		"a kind with a space":             {Consumer{Kind: "Model Config", Name: "x", Destinations: []string{"d"}}, false},
		"a kind too long":                 {Consumer{Kind: strings.Repeat("K", 129), Name: "x", Destinations: []string{"d"}}, false},
		"a name with non-ASCII":           {Consumer{Kind: "K", Name: "j\u00edra", Destinations: []string{"d"}}, false},
		"a name too long":                 {Consumer{Kind: "K", Name: strings.Repeat("n", 254), Destinations: []string{"d"}}, false},
		"an empty kind":                   {Consumer{Name: "x", Destinations: []string{"d"}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			request := validRequest()
			request.Consumers = []Consumer{test.consumer}
			if test.valid {
				require.NoError(t, validateCreate(request))
			} else {
				require.ErrorIs(t, validateCreate(request), errMalformedRequest)
			}
		})
	}
}

func TestSaveValuesTakesNoneWhenOnlyAllowingDestinations(t *testing.T) {
	operation := &Operation{Create: Create{Verb: verbUpdate}}
	data, err := saveValues(operation, nil)
	require.NoError(t, err)
	require.Nil(t, data)
	_, err = saveValues(operation, map[string]json.RawMessage{"key": json.RawMessage(`"value"`)})
	require.ErrorIs(t, err, errMalformedRequest, "a value sent anyway is refused, never written")
}
