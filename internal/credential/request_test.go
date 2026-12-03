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
		RequestID: "request", Person: Person{Issuer: "https://issuer.example.test", Subject: "alice"}, Namespace: "tenant", Secret: "tenant-credential-model-sonnet", Mode: modeApply,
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
	request.Replace = true
	require.Equal(t, request.Secret, secretName(request), "a replacement names the existing Secret")
	request.Replace, request.DestinationsOnly = false, true
	require.Equal(t, request.Secret, secretName(request), "adding destinations names the existing Secret")
}

func TestValidateCreateBoundsTheStemOfANewCredential(t *testing.T) {
	prefixes := []string{"tenant-credential-model-"}
	request := validRequest()
	request.Secret = "tenant-credential-model-" + strings.Repeat("a", maxStem-len("tenant-credential-model-"))
	require.NoError(t, validateCreate(request, prefixes))
	require.Len(t, secretName(request), validation.DNS1123SubdomainMaxLength)
	request.Secret += "a"
	require.ErrorIs(t, validateCreate(request, prefixes), errMalformedRequest)
	request.Replace = true
	require.NoError(t, validateCreate(request, prefixes), "an existing Secret keeps its full name")
}

func TestValidateCreateTakesNoFieldsWhenOnlyAddingDestinations(t *testing.T) {
	prefixes := []string{"tenant-credential-model-"}
	request := validRequest()
	request.DestinationsOnly = true
	require.ErrorIs(t, validateCreate(request, prefixes), errMalformedRequest, "no value is asked for")
	request.Fields = Fields{}
	require.NoError(t, validateCreate(request, prefixes))
	request.Consumers = nil
	require.ErrorIs(t, validateCreate(request, prefixes), errMalformedRequest, "the destinations to add are required")
}

func TestSaveValuesTakesNoneWhenOnlyAddingDestinations(t *testing.T) {
	operation := &Operation{Create: Create{DestinationsOnly: true}}
	data, err := saveValues(operation, nil)
	require.NoError(t, err)
	require.Nil(t, data)
	_, err = saveValues(operation, map[string]json.RawMessage{"key": json.RawMessage(`"value"`)})
	require.ErrorIs(t, err, errMalformedRequest, "a value sent anyway is refused, never written")
}
