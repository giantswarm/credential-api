package credential

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func TestValidateConsumerIdentities(t *testing.T) {
	bound := Consumer{APIVersion: "example.com/v1", Kind: "Connector", Name: "example", UID: "consumer-uid", Destinations: []string{"https://mcp.example.com/mcp"}}
	legacy := Consumer{Kind: "Model", Name: "example", Destinations: bound.Destinations}
	for _, testCase := range []struct {
		name      string
		consumers []Consumer
		invalid   bool
	}{
		{name: "bound", consumers: []Consumer{bound}},
		{name: "legacy", consumers: []Consumer{legacy}},
		{name: "version without UID", consumers: []Consumer{{APIVersion: bound.APIVersion, Kind: bound.Kind, Name: bound.Name}}, invalid: true},
		{name: "UID without version", consumers: []Consumer{{UID: bound.UID, Kind: bound.Kind, Name: bound.Name}}, invalid: true},
		{name: "invalid API version", consumers: []Consumer{{APIVersion: "a/b/c", Kind: bound.Kind, Name: bound.Name, UID: bound.UID}}, invalid: true},
		{name: "invalid name", consumers: []Consumer{{APIVersion: bound.APIVersion, Kind: bound.Kind, Name: "not a name", UID: bound.UID}}, invalid: true},
		{name: "duplicate", consumers: []Consumer{bound, bound}, invalid: true},
		{name: "Secret consumer", consumers: []Consumer{{APIVersion: "v1", Kind: "Secret", Name: "credential", UID: bound.UID}}, invalid: true},
		{name: "partial binding", consumers: []Consumer{bound, legacy}, invalid: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			err := validateConsumerIdentities(testCase.consumers)
			if testCase.invalid {
				require.ErrorIs(t, err, errMalformedRequest)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestSecretWritePersistsConfirmedConsumers(t *testing.T) {
	consumer := Consumer{APIVersion: "example.com/v1", Kind: "Connector", Name: "example", UID: "consumer-uid", Destinations: []string{"https://mcp.example.com/mcp"}}
	operation := &Operation{Create: Create{Secret: consumer.Name, Namespace: "tenant", Consumers: []Consumer{consumer}}, NamespaceUID: "namespace-uid:organization-uid"}
	secret := (&secretWrite{operation: operation}).secret(map[string][]byte{"token": []byte("fixture")})
	require.Equal(t, []metav1.OwnerReference{{APIVersion: consumer.APIVersion, Kind: consumer.Kind, Name: consumer.Name, UID: types.UID(consumer.UID)}}, secret.OwnerReferences)
	var recorded []Consumer
	require.NoError(t, json.Unmarshal([]byte(secret.Annotations[consumersAnnotation]), &recorded))
	require.Equal(t, operation.Consumers, recorded)
	operation.Consumers[0].UID = "replacement-uid"
	require.Equal(t, types.UID("consumer-uid"), secret.OwnerReferences[0].UID)
	legacy := (&secretWrite{operation: &Operation{Create: Create{Consumers: []Consumer{{Kind: "Model", Name: "example"}}}}}).secret(nil)
	require.NotContains(t, legacy.Annotations, consumersAnnotation)
	require.Empty(t, legacy.OwnerReferences)
}
