package credential

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/util/validation"
)

func validRequest() Create {
	return Create{
		RequestID: "request", Person: Person{Issuer: "https://issuer.example.test", Subject: "alice"}, Namespace: "tenant", Secret: "tenant-credential-model-sonnet", Mode: modeApply, Verb: verbCreate,
		Fields:    Fields{Type: "object", Properties: map[string]Field{"key": {Type: fieldTypeString, WriteOnly: true}}, Required: []string{"key"}},
		Consumers: []Consumer{{Kind: "ModelConfig", Name: "sonnet"}},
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

func TestEveryVerbNeedsTheValue(t *testing.T) {
	for _, verb := range []string{verbCreate, verbUpdate} {
		request := validRequest()
		request.Verb, request.Fields = verb, Fields{}
		require.ErrorIs(t, validateCreate(request), errMalformedRequest, "%s without fields", verb)
	}
}

func TestValidateCreateTakesConsumersAsText(t *testing.T) {
	for name, test := range map[string]struct {
		consumer Consumer
		valid    bool
	}{
		"a kind and a name":     {Consumer{Kind: "MCPServer", Name: "jira"}, true},
		"a kind with a space":   {Consumer{Kind: "Model Config", Name: "x"}, false},
		"a kind too long":       {Consumer{Kind: strings.Repeat("K", 129), Name: "x"}, false},
		"a name with non-ASCII": {Consumer{Kind: "K", Name: "j\u00edra"}, false},
		"a name too long":       {Consumer{Kind: "K", Name: strings.Repeat("n", 254)}, false},
		"an empty kind":         {Consumer{Name: "x"}, false},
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
	request := validRequest()
	request.Consumers = nil
	require.ErrorIs(t, validateCreate(request), errMalformedRequest, "every object that uses the Secret is shown")
}
