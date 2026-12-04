package credential

import (
	"bytes"
	"encoding/json"
	"io"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/yaml"
)

// renderChart runs helm template on the chart with the CI values and extra arguments, and
// returns the rendered objects by kind and name, or helm's output when it fails.
func renderChart(t *testing.T, arguments ...string) (map[string]*unstructured.Unstructured, string, error) {
	t.Helper()
	if testing.Short() {
		t.Skip("renders the chart with helm")
	}
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("requires helm")
	}
	// #nosec G204 -- The fixed executable receives fixed test values as separate arguments.
	command := exec.CommandContext(t.Context(), "helm", append([]string{"template", "credential-api", "../../helm/credential-api", "--namespace", "agent-platform-credential-api", "-f", "../../helm/credential-api/ci/ci-values.yaml"}, arguments...)...)
	rendered, err := command.CombinedOutput()
	if err != nil {
		return nil, string(rendered), err
	}
	objects := map[string]*unstructured.Unstructured{}
	decoder := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(rendered), 4096)
	for {
		object := &unstructured.Unstructured{}
		err := decoder.Decode(object)
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		if object.GetKind() != "" {
			objects[object.GetKind()+"/"+object.GetName()] = object
		}
	}
	return objects, string(rendered), nil
}

var gatewayRoute = []string{"--set", "gatewayAPI.enabled=true", "--set", "gatewayAPI.parentRefs[0].name=gateway"}

func TestChartPodAnnotationsRollThePods(t *testing.T) {
	objects, output, err := renderChart(t, "--set", "podAnnotations.checksum/secret=rotated", "--set", "podAnnotations.checksum/config=overridden")
	require.NoError(t, err, output)
	annotations, _, err := unstructured.NestedStringMap(objects["Deployment/credential-api"].Object, "spec", "template", "metadata", "annotations")
	require.NoError(t, err)
	require.Equal(t, "rotated", annotations["checksum/secret"])
	require.NotEqual(t, "overridden", annotations["checksum/config"], "the chart's own checksum is kept")
	require.Len(t, annotations["checksum/config"], 64)

	_, output, err = renderChart(t, "--set-json", `podAnnotations={"checksum/secret":1}`)
	require.Error(t, err, "annotation values are strings")
	require.Contains(t, output, "podAnnotations")
}

func TestChartRouteNamesTheSignInRule(t *testing.T) {
	objects, output, err := renderChart(t, gatewayRoute...)
	require.NoError(t, err, output)
	rules, _, err := unstructured.NestedSlice(objects["HTTPRoute/credential-api"].Object, "spec", "rules")
	require.NoError(t, err)
	paths := map[string]map[string]any{}
	for _, rule := range rules {
		rule := rule.(map[string]any)
		matches := rule["matches"].([]any)
		require.Len(t, matches, 1)
		paths[rule["name"].(string)] = matches[0].(map[string]any)["path"].(map[string]any)
	}
	require.Equal(t, map[string]map[string]any{
		"signin":      {"type": "Exact", "value": "/credentials/signin"},
		"credentials": {"type": "PathPrefix", "value": "/credentials"},
	}, paths)
	_, found := objects["AgentgatewayPolicy/credential-api-signin"]
	require.False(t, found, "the rate limit policy is off by default")
}

func TestChartSignInRateLimitTargetsTheSignInRule(t *testing.T) {
	objects, output, err := renderChart(t, slices.Concat(gatewayRoute, []string{"--set", "gatewayAPI.signInRateLimit.enabled=true", "--set", "gatewayAPI.signInRateLimit.requests=12", "--set", "gatewayAPI.signInRateLimit.unit=Hours", "--set", "gatewayAPI.signInRateLimit.burst=0"})...)
	require.NoError(t, err, output)
	policy, found := objects["AgentgatewayPolicy/credential-api-signin"]
	require.True(t, found, output)
	require.Equal(t, "agentgateway.dev/v1alpha1", policy.GetAPIVersion())
	require.Equal(t, "agent-platform-credential-api", policy.GetNamespace(), "targetRefs are same-namespace only")
	targets, _, err := unstructured.NestedSlice(policy.Object, "spec", "targetRefs")
	require.NoError(t, err)
	require.Equal(t, []any{map[string]any{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "credential-api", "sectionName": "signin"}}, targets)
	limits, _, err := unstructured.NestedSlice(policy.Object, "spec", "traffic", "rateLimit", "local")
	require.NoError(t, err)
	require.Equal(t, []any{map[string]any{"requests": int64(12), "unit": "Hours", "burst": int64(0), "key": "source.address"}}, limits)

	objects, output, err = renderChart(t, slices.Concat(gatewayRoute, []string{"--set", "gatewayAPI.signInRateLimit.enabled=true", "--set", `gatewayAPI.signInRateLimit.key=request.headers["x-real-ip"]`})...)
	require.NoError(t, err, output)
	limits, _, err = unstructured.NestedSlice(objects["AgentgatewayPolicy/credential-api-signin"].Object, "spec", "traffic", "rateLimit", "local")
	require.NoError(t, err)
	require.Equal(t, `request.headers["x-real-ip"]`, limits[0].(map[string]any)["key"])
}

func TestChartSignInRateLimitRefusesInvalidSettings(t *testing.T) {
	for name, arguments := range map[string][]string{
		"without a route":   {"--set", "gatewayAPI.signInRateLimit.enabled=true"},
		"unknown unit":      slices.Concat(gatewayRoute, []string{"--set", "gatewayAPI.signInRateLimit.enabled=true", "--set", "gatewayAPI.signInRateLimit.unit=Days"}),
		"no requests":       slices.Concat(gatewayRoute, []string{"--set", "gatewayAPI.signInRateLimit.enabled=true", "--set", "gatewayAPI.signInRateLimit.requests=0"}),
		"empty client key":  slices.Concat(gatewayRoute, []string{"--set", "gatewayAPI.signInRateLimit.enabled=true", "--set", "gatewayAPI.signInRateLimit.key="}),
		"negative burst":    slices.Concat(gatewayRoute, []string{"--set", "gatewayAPI.signInRateLimit.enabled=true", "--set", "gatewayAPI.signInRateLimit.burst=-1"}),
		"unknown parameter": slices.Concat(gatewayRoute, []string{"--set", "gatewayAPI.signInRateLimit.tokens=5"}),
	} {
		t.Run(name, func(t *testing.T) {
			_, output, err := renderChart(t, arguments...)
			require.Error(t, err, output)
		})
	}
}

func TestChartLetsTheServiceKeepFilesByNameWithinAQuota(t *testing.T) {
	objects, output, err := renderChart(t, "--set", "operationCapacity=100")
	require.NoError(t, err, output)
	rules, found, err := unstructured.NestedSlice(objects["Role/credential-api"].Object, "rules")
	require.NoError(t, err)
	require.True(t, found)
	var secretVerbs []any
	for _, rule := range rules {
		resources, _, _ := unstructured.NestedStringSlice(rule.(map[string]any), "resources")
		if slices.Contains(resources, "secrets") {
			secretVerbs, _, _ = unstructured.NestedSlice(rule.(map[string]any), "verbs")
		}
	}
	require.ElementsMatch(t, []any{"create", "get", "delete"}, secretVerbs, "no list: files are found by name")
	hard, _, err := unstructured.NestedStringMap(objects["ResourceQuota/credential-operations"].Object, "spec", "hard")
	require.NoError(t, err)
	require.Equal(t, "264", hard["count/secrets"], "two lifetimes of files at full capacity, and room for the release's own Secrets")
	require.Equal(t, "4096", hard["count/configmaps"])
}

// chartService decodes the service configuration the chart renders.
func chartService(t *testing.T, objects map[string]*unstructured.Unstructured) Config {
	t.Helper()
	raw, _, err := unstructured.NestedString(objects["ConfigMap/credential-api-config"].Object, "data", "config.json")
	require.NoError(t, err)
	var rendered struct {
		Service Config `json:"service"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &rendered))
	return rendered.Service
}

// ownerUIDValidation is the admission policy's expression that compares the owner UID, if any.
func ownerUIDValidation(t *testing.T, objects map[string]*unstructured.Unstructured) string {
	t.Helper()
	validations, _, err := unstructured.NestedSlice(objects["ValidatingAdmissionPolicy/agent-platform-credential-api-credential-target"].Object, "spec", "validations")
	require.NoError(t, err)
	for _, validation := range validations {
		if expression := validation.(map[string]any)["expression"].(string); strings.Contains(expression, organizationUIDAnnotation) {
			return expression
		}
	}
	return ""
}

func TestChartRendersTheServedNamespaces(t *testing.T) {
	objects, output, err := renderChart(t, "--set-json", `namespaceSelector={"matchLabels":{"served.example.test/credentials":"true"}}`, "--set", "ownerLabels.name=owners.example.test/name", "--set", "ownerLabels.uid=owners.example.test/uid", "--set", "listingAccess.group=example.test", "--set", "listingAccess.resource=widgets", "--set", "listingAccess.verb=list", "--set", "listingAccess.unownedVerb=update")
	require.NoError(t, err, output)
	configuration := chartService(t, objects)
	namespaces, err := newServedNamespaces(configuration)
	require.NoError(t, err)
	require.Equal(t, "served.example.test/credentials=true", namespaces.selector.String())
	require.Equal(t, OwnerLabels{Name: "owners.example.test/name", UID: "owners.example.test/uid"}, namespaces.owner)
	require.Equal(t, ListingAccess{Group: "example.test", Resource: "widgets", Verb: "list", UnownedVerb: "update"}, namespaces.access)
	require.Contains(t, ownerUIDValidation(t, objects), "namespaceObject.metadata.labels['owners.example.test/uid']")

	objects, output, err = renderChart(t)
	require.NoError(t, err, output)
	configuration = chartService(t, objects)
	require.Nil(t, configuration.NamespaceSelector)
	require.True(t, configuration.Tenancy)
	_, err = newServedNamespaces(configuration)
	require.NoError(t, err, "the default values keep the deprecated tenancy")
	require.Contains(t, ownerUIDValidation(t, objects), "namespaceObject.metadata.labels['agent-platform.giantswarm.io/organization-uid']")

	objects, output, err = renderChart(t, "--set", "tenancy=false")
	require.NoError(t, err, output)
	require.Empty(t, ownerUIDValidation(t, objects), "a namespace without owner labels has no owner UID to compare")

	_, output, err = renderChart(t, "--set-json", `namespaceSelector="served"`)
	require.Error(t, err, output)
}
