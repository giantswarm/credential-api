package credential

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apiserver/pkg/storage/names"
)

func validRequest() Create {
	return Create{
		RequestID: "request", Person: Person{Issuer: "https://issuer.example.test", Subject: "alice"}, Namespace: "tenant", GenerateName: "tenant-credential-model-sonnet-", Mode: modeApply, Verb: verbCreate,
		Fields:    Fields{Type: "object", Properties: map[string]Field{"key": {Type: fieldTypeString, WriteOnly: true}}, Required: []string{"key"}},
		Consumers: []Consumer{{Kind: "ModelConfig", Name: "sonnet"}},
	}
}

func TestSecretNameAppendsARandomSuffixToGenerateNameOnlyForANewCredential(t *testing.T) {
	request := validRequest()
	generated := map[string]bool{}
	for range 64 {
		name := secretName(request)
		suffix, found := strings.CutPrefix(name, request.GenerateName)
		require.True(t, found, name)
		require.Len(t, suffix, suffixLength)
		require.Empty(t, strings.Trim(suffix, suffixAlphabet), "only the alphabet's characters")
		require.Empty(t, validation.IsDNS1123Subdomain(name))
		generated[name] = true
	}
	require.Greater(t, len(generated), 60, "every operation draws its own suffix")
	update := asVerb(request, verbUpdate)
	require.Equal(t, update.Name, secretName(update), "an update names the existing Secret")
}

func TestSecretNameCutsGenerateNameLikeTheAPIServer(t *testing.T) {
	request := validRequest()
	request.GenerateName = strings.Repeat("a", 200) + "-"
	require.NoError(t, validateCreate(request))
	name := secretName(request)
	require.Len(t, name, names.MaxGeneratedNameLength+suffixLength)
	require.True(t, strings.HasPrefix(name, request.GenerateName[:names.MaxGeneratedNameLength]))
}

func TestValidateCreateTakesNameOrGenerateNameByVerb(t *testing.T) {
	request := validRequest()
	request.GenerateName = "Not_A_Prefix-"
	require.ErrorIs(t, validateCreate(request), errMalformedRequest)
	request.GenerateName = ""
	require.ErrorIs(t, validateCreate(request), errMalformedRequest, "a create needs generateName")
	request = validRequest()
	request.Name = "tenant-credential-model-sonnet"
	require.ErrorIs(t, validateCreate(request), errMalformedRequest, "a create takes no name")

	update := asVerb(validRequest(), verbUpdate)
	require.NoError(t, validateCreate(update))
	update.Name = strings.Repeat("a", validation.DNS1123SubdomainMaxLength)
	require.NoError(t, validateCreate(update), "an existing Secret keeps its full name")
	update.Name = "Not_A_Secret"
	require.ErrorIs(t, validateCreate(update), errMalformedRequest)
	update = asVerb(validRequest(), verbUpdate)
	update.GenerateName = "tenant-credential-model-sonnet-"
	require.ErrorIs(t, validateCreate(update), errMalformedRequest, "an update takes no generateName")
}

func TestValidateCreateTakesTheVerbEnum(t *testing.T) {
	for verb, valid := range map[string]bool{verbCreate: true, verbUpdate: true, "replace": false, "add-destinations": false, "patch": false, "": false, "Create": false} {
		t.Run(verb, func(t *testing.T) {
			request := validRequest()
			request.Verb = verb
			if verb == verbUpdate {
				request = asVerb(request, verb)
			}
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
		request := asVerb(validRequest(), verb)
		request.Fields = Fields{}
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
