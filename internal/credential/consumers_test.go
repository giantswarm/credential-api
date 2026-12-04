package credential

import (
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/giantswarm/credential-api/destinations"
)

func consumer(apiVersion, kind, name string, spec map[string]any) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": map[string]any{"name": name, "namespace": "tenant"}, "spec": spec}}
}

func TestSeededListHoldsEveryConsumersSecretOnce(t *testing.T) {
	list := seededList("tenant", []unstructured.Unstructured{
		consumer("api.kagent.dev/v1alpha2", "ModelConfig", "a", map[string]any{"provider": "Anthropic", "apiKeySecret": "tenant-credential-claude-sonnet"}), // #nosec G101 -- Secret names, not credentials.
		consumer("api.kagent.dev/v1alpha2", "ModelConfig", "b", map[string]any{"provider": "Anthropic", "apiKeySecret": "tenant-credential-claude-sonnet"}), // #nosec G101 -- Secret names, not credentials.
		consumer("api.kagent.dev/v1alpha2", "ModelConfig", "c", map[string]any{"provider": "OpenAI", "apiKeySecret": "tenant-credential-claude-sonnet"}),    // #nosec G101 -- Secret names, not credentials.
		consumer("api.kagent.dev/v1alpha2", "EgressPolicy", "d", map[string]any{"destinations": []any{map[string]any{"authentication": map[string]any{"secretKeyRef": map[string]any{"name": "no-origin"}}}}}),
	})
	require.Equal(t, destinations.ConfigMapName, list.Name)
	require.Equal(t, "tenant", list.Namespace)
	require.Equal(t, map[string]string{"tenant-credential-claude-sonnet": "provider:Anthropic,provider:OpenAI", "no-origin": ""}, list.Data) // #nosec G101 -- Secret names, not credentials.
	require.Empty(t, seededList("empty", nil).Data, "a namespace without consumers gets an empty list")
}
