package credential

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/giantswarm/credential-api/destinations"
)

func TestCanonicalConsumersSortsAndDeduplicatesEachConsumerAsGiven(t *testing.T) {
	consumers := []Consumer{
		{Kind: "MCPServer", Name: "a", Destinations: []string{"https://API.example.com/mcp", "https://api.example.com:443/other", "https://API.example.com/mcp"}},
		{Kind: "ModelConfig", Name: "b", Destinations: []string{"provider:OpenAI", "endpoint:acme", "provider:Anthropic"}},
	}
	canonical, err := canonicalConsumers(consumers)
	require.NoError(t, err)
	require.Equal(t, []Consumer{
		{Kind: "MCPServer", Name: "a", Destinations: []string{"https://API.example.com/mcp", "https://api.example.com:443/other"}},
		{Kind: "ModelConfig", Name: "b", Destinations: []string{"endpoint:acme", "provider:Anthropic", "provider:OpenAI"}},
	}, canonical, "destinations are opaque: no case folding, port or path rewriting")
	require.Equal(t, "provider:OpenAI", consumers[1].Destinations[0], "the request is not changed in place")
}

func TestCanonicalConsumersRefusesAnEntryAboveItsLimit(t *testing.T) {
	consumers := make([]Consumer, 0, 64)
	for i := range 3 {
		destinations := make([]string, 0, 64)
		for j := range 64 {
			destinations = append(destinations, strings.Repeat(string(rune('a'+i)), 500)+string(rune('a'+j%26))+string(rune('a'+j/26)))
		}
		consumers = append(consumers, Consumer{Kind: "MCPServer", Name: "x", Destinations: destinations})
	}
	_, err := canonicalConsumers(consumers)
	require.ErrorIs(t, err, errMalformedRequest)
	_, err = canonicalConsumers(consumers[:2])
	require.NoError(t, err, "128 destinations of 502 bytes fit in 64 KiB")
}

func TestNextEntryAddsTheConfirmedDestinationsForEveryWrite(t *testing.T) {
	consumers := []Consumer{
		{Kind: "MCPServer", Name: "a", Destinations: []string{"https://api.example.com", "provider:Anthropic"}},
		{Kind: "MCPServer", Name: "b", Destinations: []string{"https://api.example.com", "endpoint:acme"}},
	}
	current := []string{"https://old.example.com", "provider:Anthropic"}
	for name, request := range map[string]Create{
		"create":                          {Verb: verbCreate, Consumers: consumers, Fields: Fields{Type: "object"}},
		"update with fields":              {Verb: verbUpdate, Consumers: consumers, Fields: Fields{Type: "object"}},
		"update adding only destinations": {Verb: verbUpdate, Consumers: consumers},
	} {
		t.Run(name, func(t *testing.T) {
			operation := &Operation{Create: request}
			require.Equal(t, []string{"endpoint:acme", "https://api.example.com", "https://old.example.com", "provider:Anthropic"}, nextEntry(operation, current), "no write removes a destination")
			require.Equal(t, []string{"endpoint:acme", "https://api.example.com", "provider:Anthropic"}, nextEntry(operation, nil))
			require.Equal(t, nextEntry(operation, current), nextEntry(operation, nextEntry(operation, current)), "writing the entry again leaves the same entry")
		})
	}
}

func TestWriteEntryReportsAFullListOnlyForItsSize(t *testing.T) {
	tooLong := apierrors.NewInvalid(schema.GroupKind{Kind: "ConfigMap"}, destinations.ConfigMapName, field.ErrorList{field.TooLong(field.NewPath("data"), "", 1<<20)})
	policyDenied := apierrors.NewInvalid(schema.GroupKind{Kind: "ConfigMap"}, destinations.ConfigMapName, field.ErrorList{field.Invalid(field.NewPath(""), nil, "ValidatingAdmissionPolicy 'frozen-list' denied request")})
	for name, test := range map[string]struct {
		update error
		want   error
	}{
		"a list above the ConfigMap limit":  {update: tooLong, want: errDestinationListFull},
		"a request above the API's limit":   {update: apierrors.NewRequestEntityTooLargeError("limit is 3145728"), want: errDestinationListFull},
		"an admission policy's denial":      {update: policyDenied, want: errDependencyUnavailable},
		"an Invalid answer without a cause": {update: apierrors.NewInvalid(schema.GroupKind{Kind: "ConfigMap"}, destinations.ConfigMapName, nil), want: errDependencyUnavailable},
		"a forbidden write":                 {update: apierrors.NewForbidden(schema.GroupResource{Resource: "configmaps"}, destinations.ConfigMapName, nil), want: errDependencyUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			client := fake.NewClientset(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: destinations.ConfigMapName, Namespace: "tenant"}})
			client.PrependReactor("update", "configmaps", func(clienttesting.Action) (bool, runtime.Object, error) {
				return true, nil, test.update
			})
			service := &Service{admin: client}
			service.lists = &lists{service: service}
			operation := &Operation{Create: Create{Namespace: "tenant", Secret: "tenant-credential-model", Verb: verbUpdate, Consumers: []Consumer{{Kind: "Model", Name: "x", Destinations: []string{"provider:Anthropic"}}}}} // #nosec G101 -- The Secret field holds a fixture Secret name, not a credential.
			_, _, err := service.lists.writeEntry(t.Context(), operation)
			require.ErrorIs(t, err, test.want)
			if test.want != errDestinationListFull {
				require.NotErrorIs(t, err, errDestinationListFull)
			}
		})
	}
}

func TestFitsRefusesAnEntryThatWouldNotFitBeforeAnyWrite(t *testing.T) {
	held := make([]string, 0, 128)
	for index := range 128 {
		held = append(held, fmt.Sprintf("https://%03d.%s", index, strings.Repeat("a", 499)))
	}
	entry, err := destinations.FormatEntry(held)
	require.NoError(t, err)
	client := fake.NewClientset(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: destinations.ConfigMapName, Namespace: "tenant"}, Data: map[string]string{"tenant-credential-model": entry}})
	service := &Service{admin: client}
	service.lists = &lists{service: service}
	operation := &Operation{Create: Create{Namespace: "tenant", Secret: "tenant-credential-model", Verb: verbUpdate, Fields: Fields{Type: "object"}, Consumers: []Consumer{{Kind: "Model", Name: "x", Destinations: []string{"provider:Overflow"}}}}} // #nosec G101 -- The Secret field holds a fixture Secret name, not a credential.
	require.ErrorIs(t, service.lists.fits(t.Context(), operation), errDestinationListFull)
	operation.Consumers[0].Destinations = []string{held[0]}
	require.NoError(t, service.lists.fits(t.Context(), operation), "a destination the entry holds adds nothing")
	for _, action := range client.Actions() {
		require.Equal(t, "get", action.GetVerb(), "fits writes nothing")
	}
}
