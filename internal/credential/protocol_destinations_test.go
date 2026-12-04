package credential

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"github.com/giantswarm/credential-api/destinations"
)

var (
	modelConfigs   = schema.GroupVersionResource{Group: "api.kagent.dev", Version: "v1alpha2", Resource: "modelconfigs"}
	mcpServers     = schema.GroupVersionResource{Group: "muster.giantswarm.io", Version: "v1alpha1", Resource: "mcpservers"}
	egressPolicies = schema.GroupVersionResource{Group: "api.kagent.dev", Version: "v1alpha2", Resource: "egresspolicies"}
)

// installConsumerKinds serves the consumer kinds with schemaless CRDs, so their objects hold any
// spec.
func (f *protocolFixture) installConsumerKinds(t *testing.T) dynamic.Interface {
	t.Helper()
	client, err := dynamic.NewForConfig(f.base)
	require.NoError(t, err)
	definitions := schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}
	for _, kind := range []struct {
		resource schema.GroupVersionResource
		kind     string
	}{{modelConfigs, "ModelConfig"}, {mcpServers, "MCPServer"}, {egressPolicies, "EgressPolicy"}} {
		definition := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
			"metadata": map[string]any{"name": kind.resource.Resource + "." + kind.resource.Group},
			"spec": map[string]any{
				"group": kind.resource.Group, "scope": "Namespaced",
				"names":    map[string]any{"plural": kind.resource.Resource, "singular": strings.ToLower(kind.kind), "kind": kind.kind},
				"versions": []any{map[string]any{"name": kind.resource.Version, "served": true, "storage": true, "schema": map[string]any{"openAPIV3Schema": map[string]any{"type": "object", "x-kubernetes-preserve-unknown-fields": true}}}},
			},
		}}
		_, err := client.Resource(definitions).Create(t.Context(), definition, metav1.CreateOptions{})
		require.NoError(t, err)
		require.Eventually(t, func() bool {
			_, err := client.Resource(kind.resource).Namespace("tenant").List(t.Context(), metav1.ListOptions{})
			return err == nil
		}, 20*time.Second, 100*time.Millisecond, kind.kind)
	}
	return client
}

// organization creates an organization namespace where alice may write Secrets.
func (f *protocolFixture) organization(t *testing.T, name string) {
	t.Helper()
	_, err := f.admin.CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{"agent-platform.giantswarm.io/organization": "example", "agent-platform.giantswarm.io/organization-uid": "organization-uid"}}}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = f.admin.RbacV1().Roles(name).Create(t.Context(), &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "credential-writer"}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"create", "update"}}}}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = f.admin.RbacV1().RoleBindings(name).Create(t.Context(), &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "credential-writer"}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "credential-writer"}, Subjects: []rbacv1.Subject{{Kind: "User", APIGroup: rbacv1.GroupName, Name: "oidc:alice"}}}, metav1.CreateOptions{})
	require.NoError(t, err)
}

func (f *protocolFixture) list(t *testing.T, namespace string) map[string]string {
	t.Helper()
	list, err := f.admin.CoreV1().ConfigMaps(namespace).Get(t.Context(), destinations.ConfigMapName, metav1.GetOptions{})
	require.NoError(t, err)
	return list.Data
}

func (f *protocolFixture) saveAs(t *testing.T, subject, id string, values map[string]json.RawMessage) (*Status, error) {
	t.Helper()
	person, token := Person{Issuer: f.idp.server.URL, Subject: subject}, f.idp.token(t, subject, "")
	confirmation, err := f.service.Confirmation(t.Context(), person, token, id)
	if err != nil {
		return nil, err
	}
	return f.service.Save(t.Context(), person, token, id, Save{Version: confirmation.Version, Confirmation: confirmation.Confirmation, Values: values})
}

func TestCredentialDestinationList(t *testing.T) {
	f := protocolSetup(t)
	consumers := f.installConsumerKinds(t)
	values := map[string]json.RawMessage{"client_id": json.RawMessage(`"synthetic-id"`), "client_secret": json.RawMessage(`"` + sentinel + `"`), "file": json.RawMessage(`"synthetic-file"`)}
	model := func(namespace, name string, spec map[string]any) {
		t.Helper()
		_, err := consumers.Resource(modelConfigs).Namespace(namespace).Create(t.Context(), &unstructured.Unstructured{Object: map[string]any{"apiVersion": "api.kagent.dev/v1alpha2", "kind": "ModelConfig", "metadata": map[string]any{"name": name}, "spec": spec}}, metav1.CreateOptions{})
		require.NoError(t, err)
	}

	t.Run("a namespace without a list gets one from its consumers of the moment", func(t *testing.T) {
		f.organization(t, "seeded")
		model("seeded", "sonnet", map[string]any{"provider": "Anthropic", "model": "claude-sonnet", "apiKeySecret": "tenant-credential-claude-sonnet"}) // #nosec G101 -- Secret names, not credentials.
		_, err := consumers.Resource(mcpServers).Namespace("seeded").Create(t.Context(), &unstructured.Unstructured{Object: map[string]any{"apiVersion": "muster.giantswarm.io/v1alpha1", "kind": "MCPServer", "metadata": map[string]any{"name": "jira"}, "spec": map[string]any{
			"url": "https://mcp.example.test/mcp", "headersFrom": []any{map[string]any{"name": "Authorization", "valueFrom": map[string]any{"name": "tenant-credential-connector-jira"}}},
		}}}, metav1.CreateOptions{})
		require.NoError(t, err)
		_, err = f.admin.CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "not-an-organization"}}, metav1.CreateOptions{})
		require.NoError(t, err)

		f.service.lists.seed(t.Context())
		require.Equal(t, map[string]string{"tenant-credential-claude-sonnet": "provider:Anthropic", "tenant-credential-connector-jira": "https://mcp.example.test"}, f.list(t, "seeded")) // #nosec G101 -- Secret names, not credentials.
		_, err = f.admin.CoreV1().ConfigMaps("not-an-organization").Get(t.Context(), destinations.ConfigMapName, metav1.GetOptions{})
		require.True(t, apierrors.IsNotFound(err), "only organization namespaces get a list")

		model("seeded", "later", map[string]any{"provider": "OpenAI", "apiKeySecret": "tenant-credential-claude-sonnet"}) // #nosec G101 -- Secret names, not credentials.
		f.service.lists.seed(t.Context())
		require.Equal(t, "provider:Anthropic", f.list(t, "seeded")["tenant-credential-claude-sonnet"], "an existing list is never changed by seeding")

		f.requestsMu.Lock()
		defer f.requestsMu.Unlock()
		for _, request := range f.requests {
			require.NotContains(t, request, "/secrets", "seeding reads no Secret")
		}
	})

	t.Run("the first save in a namespace without a list keeps today's credentials", func(t *testing.T) {
		f.organization(t, "fresh")
		model("fresh", "sonnet", map[string]any{"provider": "Anthropic", "apiKeySecret": "tenant-credential-claude-sonnet"}) // #nosec G101 -- Secret names, not credentials.
		creation := f.request("fresh", "alice")
		creation.Namespace = "fresh"
		operation := f.open(t, creation)
		saved, err := f.saveAs(t, "alice", operation.ID, values)
		require.NoError(t, err)
		require.Equal(t, map[string]string{"tenant-credential-claude-sonnet": "provider:Anthropic", saved.Secret: "https://provider.example.test"}, f.list(t, "fresh")) // #nosec G101 -- Secret names, not credentials.
	})

	var name string
	t.Run("an apply save writes the entry, then the Secret, and names both once complete", func(t *testing.T) {
		operation := f.open(t, f.request("listed", "alice"))
		require.Empty(t, operation.Secret, "nothing can reference a credential before its save")
		require.Empty(t, operation.Destinations)
		name = f.name(t, operation.ID)
		require.True(t, strings.HasPrefix(name, "tenant-credential-model-listed-"), name)
		_, err := f.admin.CoreV1().Secrets("tenant").Get(t.Context(), name, metav1.GetOptions{})
		require.True(t, apierrors.IsNotFound(err))

		saved, err := f.saveAs(t, "alice", operation.ID, values)
		require.NoError(t, err)
		require.Equal(t, complete, saved.State)
		require.Equal(t, name, saved.Secret)
		require.Equal(t, []string{"https://provider.example.test"}, saved.Destinations)
		require.Equal(t, "https://provider.example.test", f.list(t, "tenant")[name])
		status, err := f.service.ManagerStatus(t.Context(), managerIdentity, operation.ID)
		require.NoError(t, err)
		require.Equal(t, name, status.Secret)
		_, err = f.admin.CoreV1().Secrets("tenant").Get(t.Context(), name, metav1.GetOptions{})
		require.NoError(t, err)
	})

	destinationsOnly := func(requestID, subject, mode string, destinations ...string) Create {
		creation := f.request(requestID, subject)
		creation.Secret, creation.DestinationsOnly, creation.Fields, creation.Mode = name, true, Fields{}, mode
		creation.Consumers = []Consumer{{Kind: "ModelConfig", Name: requestID, Destinations: destinations}}
		if mode == modeCommit {
			creation.Recipients = []string{f.commitKey.Recipient().String()}
		}
		return creation
	}

	t.Run("adding a destination keeps the value and joins the entry", func(t *testing.T) {
		before, err := f.admin.CoreV1().Secrets("tenant").Get(t.Context(), name, metav1.GetOptions{})
		require.NoError(t, err)
		operation := f.open(t, destinationsOnly("also-anthropic", "alice", modeApply, "provider:Anthropic"))
		person, token := Person{Issuer: f.idp.server.URL, Subject: "alice"}, f.idp.token(t, "alice", "")
		confirmation, err := f.service.Confirmation(t.Context(), person, token, operation.ID)
		require.NoError(t, err)
		require.Equal(t, name, confirmation.Secret)
		require.True(t, confirmation.DestinationsOnly)
		_, err = f.service.Save(t.Context(), person, token, operation.ID, Save{Version: confirmation.Version, Confirmation: confirmation.Confirmation, Values: values})
		require.ErrorIs(t, err, errMalformedRequest, "no value is taken")

		saved, err := f.saveAs(t, "alice", operation.ID, nil)
		require.NoError(t, err)
		require.Equal(t, complete, saved.State)
		require.Equal(t, []string{"https://provider.example.test", "provider:Anthropic"}, saved.Destinations)
		require.Equal(t, "https://provider.example.test,provider:Anthropic", f.list(t, "tenant")[name])
		after, err := f.admin.CoreV1().Secrets("tenant").Get(t.Context(), name, metav1.GetOptions{})
		require.NoError(t, err)
		require.Equal(t, before.ResourceVersion, after.ResourceVersion, "the Secret is not written")

		editor := f.open(t, destinationsOnly("also-editor", "editor", modeApply, "provider:OpenAI"))
		_, err = f.saveAs(t, "editor", editor.ID, nil)
		require.ErrorIs(t, err, errSecretWriteDenied, "only someone who may update the Secret allows it somewhere new")
		require.Equal(t, "https://provider.example.test,provider:Anthropic", f.list(t, "tenant")[name])
	})

	t.Run("adding a destination in commit mode returns the entry and writes nothing", func(t *testing.T) {
		before := f.list(t, "tenant")
		operation := f.open(t, destinationsOnly("also-endpoint", "alice", modeCommit, "endpoint:acme"))
		saved, err := f.commitSave(t, f.service, "alice", operation.ID, nil)
		require.NoError(t, err)
		require.Equal(t, complete, saved.State)
		require.Empty(t, saved.FileState, "there is no file to fetch")
		require.Equal(t, name, saved.Secret)
		require.Equal(t, []string{"endpoint:acme", "https://provider.example.test", "provider:Anthropic"}, saved.Destinations)
		require.Equal(t, before, f.list(t, "tenant"), "the pull request carries the change")
		_, err = f.admin.CoreV1().Secrets("agent-platform-credential-api").Get(t.Context(), fileName(operation.ID), metav1.GetOptions{})
		require.True(t, apierrors.IsNotFound(err))
	})

	t.Run("a refused list write releases the claim before the Secret is written", func(t *testing.T) {
		fail := admissionv1.Fail
		_, err := f.admin.AdmissionregistrationV1().ValidatingAdmissionPolicies().Create(t.Context(), &admissionv1.ValidatingAdmissionPolicy{ObjectMeta: metav1.ObjectMeta{Name: "frozen-list"}, Spec: admissionv1.ValidatingAdmissionPolicySpec{FailurePolicy: &fail, MatchConstraints: &admissionv1.MatchResources{ResourceRules: []admissionv1.NamedRuleWithOperations{{RuleWithOperations: admissionv1.RuleWithOperations{Operations: []admissionv1.OperationType{admissionv1.Create, admissionv1.Update}, Rule: admissionv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"configmaps"}}}}}}, Validations: []admissionv1.Validation{{Expression: "request.namespace != 'tenant' || request.name != 'credential-destinations'", Message: "list frozen"}}}}, metav1.CreateOptions{})
		require.NoError(t, err)
		_, err = f.admin.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(t.Context(), &admissionv1.ValidatingAdmissionPolicyBinding{ObjectMeta: metav1.ObjectMeta{Name: "frozen-list"}, Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{PolicyName: "frozen-list", ValidationActions: []admissionv1.ValidationAction{admissionv1.Deny}}}, metav1.CreateOptions{})
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = f.admin.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Delete(t.Context(), "frozen-list", metav1.DeleteOptions{})
		})
		require.Eventually(t, func() bool {
			list, err := f.admin.CoreV1().ConfigMaps("tenant").Get(t.Context(), destinations.ConfigMapName, metav1.GetOptions{})
			if err != nil {
				return false
			}
			_, err = f.admin.CoreV1().ConfigMaps("tenant").Update(t.Context(), list, metav1.UpdateOptions{DryRun: []string{metav1.DryRunAll}})
			return apierrors.IsInvalid(err) || apierrors.IsForbidden(err)
		}, 10*time.Second, 50*time.Millisecond)

		operation := f.open(t, f.request("frozen", "alice"))
		_, err = f.saveAs(t, "alice", operation.ID, values)
		require.ErrorIs(t, err, errDependencyUnavailable)
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		require.Equal(t, pending, stored.State, "the person can save again once the list takes writes")
		_, err = f.admin.CoreV1().Secrets("tenant").Get(t.Context(), stored.Name, metav1.GetOptions{})
		require.True(t, apierrors.IsNotFound(err), "no Secret without its entry")
	})
}
