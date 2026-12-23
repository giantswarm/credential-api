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

func TestChartKeepsOperationRecordsWithinAQuotaAndNoSecrets(t *testing.T) {
	objects, output, err := renderChart(t, "--set", "operationCapacity=100")
	require.NoError(t, err, output)
	rules, found, err := unstructured.NestedSlice(objects["Role/credential-api"].Object, "rules")
	require.NoError(t, err)
	require.True(t, found)
	var resources []string
	for _, rule := range rules {
		names, _, _ := unstructured.NestedStringSlice(rule.(map[string]any), "resources")
		resources = append(resources, names...)
	}
	require.Equal(t, []string{"configmaps"}, resources, "encrypted files wait in the operation records, not in Secrets")
	hard, _, err := unstructured.NestedStringMap(objects["ResourceQuota/credential-operations"].Object, "spec", "hard")
	require.NoError(t, err)
	require.Equal(t, map[string]string{"count/configmaps": "4096"}, hard)
}

// chartService decodes the service configuration the chart renders.
func chartService(t *testing.T, objects map[string]*unstructured.Unstructured) map[string]any {
	t.Helper()
	raw, _, err := unstructured.NestedString(objects["ConfigMap/credential-api-config"].Object, "data", "config.json")
	require.NoError(t, err)
	var rendered map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &rendered))
	return rendered
}

func TestChartServesWhereManagersAreBoundAndKeepsNoAuditRecords(t *testing.T) {
	objects, output, err := renderChart(t)
	require.NoError(t, err, output)
	rendered := chartService(t, objects)
	require.NotContains(t, rendered, "auditRetention")
	service := rendered["service"].(map[string]any)
	for _, removed := range []string{"namespaceSelector", "auditCapacity"} {
		require.NotContains(t, service, removed)
	}
	encoded, err := json.Marshal(service)
	require.NoError(t, err)
	var configuration Config
	strict(t, encoded, &configuration)
	rules, _, err := unstructured.NestedSlice(objects["ClusterRole/agent-platform-credential-api-credential-api"].Object, "rules")
	require.NoError(t, err)
	require.Equal(t, []any{
		map[string]any{"apiGroups": []any{"authentication.k8s.io"}, "resources": []any{"tokenreviews"}, "verbs": []any{"create"}},
		map[string]any{"apiGroups": []any{"authorization.k8s.io"}, "resources": []any{"subjectaccessreviews"}, "verbs": []any{"create"}},
		map[string]any{"apiGroups": []any{"authentication.k8s.io"}, "resources": []any{"users", "groups"}, "verbs": []any{"impersonate:user-info"}},
	}, rules, "credential-api reads nothing in the namespaces it writes credentials in, and acts there only as a person")
	writer, found := objects["ClusterRole/credential-api:writer"]
	require.True(t, found)
	rules, _, err = unstructured.NestedSlice(writer.Object, "rules")
	require.NoError(t, err)
	require.Equal(t, []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"impersonate-on:user-info:create", "impersonate-on:user-info:update"}}}, rules, "only Secret writes, only as a person, only where it is bound")

	for name, arguments := range map[string][]string{
		"a namespace selector": {"--set-json", `namespaceSelector={"matchLabels":{"served.example.test/credentials":"true"}}`},
		"audit capacity":       {"--set", "auditCapacity=10"},
		"audit retention":      {"--set", "auditRetention=720h"},
		"a destination list":   {"--set", "destinationList=allowed-destinations"},
	} {
		t.Run(name, func(t *testing.T) {
			_, output, err := renderChart(t, arguments...)
			require.Error(t, err, output)
		})
	}
}

// The platform's admission holds a Secret write to credential Secrets when its user is no
// ServiceAccount and carries no authentication.kubernetes.io/credential-id, the extra the API
// server sets on everyone who signs in. credential-api must not be able to assert either: its
// roles impersonate only users and groups, only in user-info mode. An extra is authorized as the
// subresource userextras/<key>, a ServiceAccount through impersonate:serviceaccount, and both
// through the legacy impersonate verb, which the API server falls back to when a constrained
// check fails.
func TestChartRolesImpersonateOnlyUsersAndGroups(t *testing.T) {
	objects, output, err := renderChart(t)
	require.NoError(t, err, output)
	impersonating := 0
	for key, object := range objects {
		if kind := object.GetKind(); kind != "ClusterRole" && kind != "Role" {
			continue
		}
		rules, _, err := unstructured.NestedSlice(object.Object, "rules")
		require.NoError(t, err)
		for _, rule := range rules {
			fields := rule.(map[string]any)
			verbs, _, err := unstructured.NestedStringSlice(fields, "verbs")
			require.NoError(t, err)
			resources, _, err := unstructured.NestedStringSlice(fields, "resources")
			require.NoError(t, err)
			for _, verb := range verbs {
				require.NotEqual(t, "*", verb, "%s: a wildcard includes the legacy impersonate verb", key)
				if !strings.HasPrefix(verb, "impersonate") || strings.HasPrefix(verb, "impersonate-on:user-info:") {
					continue
				}
				impersonating++
				require.Equal(t, "impersonate:user-info", verb, key)
				require.Subset(t, []string{"users", "groups"}, resources, key)
			}
		}
	}
	require.NotZero(t, impersonating)
}

func TestChartShipsTheManagerRoleAndNoPlatformKnowledge(t *testing.T) {
	objects, output, err := renderChart(t)
	require.NoError(t, err, output)
	role, found := objects["ClusterRole/credential-api:manager"]
	require.True(t, found)
	rules, _, err := unstructured.NestedSlice(role.Object, "rules")
	require.NoError(t, err)
	require.Equal(t, []any{map[string]any{"apiGroups": []any{"credential.giantswarm.io"}, "resources": []any{"operations"}, "verbs": []any{"create"}}}, rules)
	for key, object := range objects {
		if object.GetKind() == "RoleBinding" || object.GetKind() == "ClusterRoleBinding" {
			roleName, _, _ := unstructured.NestedString(object.Object, "roleRef", "name")
			require.NotContains(t, roleName, "credential-api:", "%s: whoever deploys a manager binds the role", key)
		}
		require.NotContains(t, []string{"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"}, object.GetKind(), key)
	}
	_, found = objects["ClusterRole/credential-api:viewer"]
	require.False(t, found, "there is no listing")
	_, found = objects["Role/credential-managers"]
	require.False(t, found)
	for _, platform := range []string{"agent-platform.giantswarm.io", "muster.giantswarm.io", "kagent", "organization"} {
		require.NotContains(t, output, platform)
	}
}

func TestChartOpensTheManagerPortOnlyToManagerNamespaces(t *testing.T) {
	pagePorts := map[string]any{"ports": []any{map[string]any{"port": int64(8080), "protocol": "TCP"}, map[string]any{"port": int64(9090), "protocol": "TCP"}}}
	for name, test := range map[string]struct {
		arguments []string
		ingress   []any
	}{
		"no manager namespace opens the manager port to no one": {ingress: []any{pagePorts}},
		"manager namespaces": {
			arguments: []string{"--set-json", `networkPolicy.managerNamespaces=["agent-platform-model-manager","agent-platform-connector-manager"]`},
			ingress: []any{pagePorts, map[string]any{
				"from":  []any{map[string]any{"namespaceSelector": map[string]any{"matchExpressions": []any{map[string]any{"key": "kubernetes.io/metadata.name", "operator": "In", "values": []any{"agent-platform-model-manager", "agent-platform-connector-manager"}}}}}},
				"ports": []any{map[string]any{"port": int64(8081), "protocol": "TCP"}},
			}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			objects, output, err := renderChart(t, test.arguments...)
			require.NoError(t, err, output)
			ingress, _, err := unstructured.NestedSlice(objects["NetworkPolicy/credential-api"].Object, "spec", "ingress")
			require.NoError(t, err)
			require.Equal(t, test.ingress, ingress)
			ports, _, err := unstructured.NestedSlice(objects["Service/credential-api"].Object, "spec", "ports")
			require.NoError(t, err)
			require.Contains(t, ports, map[string]any{"name": "manager", "port": int64(8081), "targetPort": "manager"})
		})
	}
	_, output, err := renderChart(t, "--set-json", `networkPolicy.managerNamespaces=["a","a"]`)
	require.Error(t, err, output)
}
