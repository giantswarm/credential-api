package credential

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func (f *protocolFixture) listLogin(t *testing.T, client *http.Client, namespace, subject string) (int, []byte) {
	t.Helper()
	f.idp.mu.Lock()
	f.idp.subject = subject
	f.idp.mu.Unlock()
	status, body, _ := protocolRequest(t, client, http.MethodGet, f.standalone.URL+listSignIn(namespace), nil, nil)
	return status, body
}

func (f *protocolFixture) listCredentials(t *testing.T, client *http.Client, namespace string) (int, Credentials) {
	t.Helper()
	status, body, _ := protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserPrefix+"/api/v1/namespaces/"+namespace+"/credentials", nil, readHeaders)
	var credentials Credentials
	if status == http.StatusOK {
		require.NoError(t, json.Unmarshal(body, &credentials), string(body))
	}
	return status, credentials
}

func TestCredentialListing(t *testing.T) {
	f := protocolSetup(t)
	consumers := f.installConsumerKinds(t)
	values := map[string]json.RawMessage{"client_id": json.RawMessage(`"synthetic-id"`), "client_secret": json.RawMessage(`"` + sentinel + `"`), "file": json.RawMessage(`"synthetic-file"`)}
	model := func(name string, spec map[string]any) {
		t.Helper()
		_, err := consumers.Resource(modelConfigs).Namespace("listing").Create(t.Context(), &unstructured.Unstructured{Object: map[string]any{"apiVersion": "api.kagent.dev/v1alpha2", "kind": "ModelConfig", "metadata": map[string]any{"name": name}, "spec": spec}}, metav1.CreateOptions{})
		require.NoError(t, err)
	}
	f.organization(t, "listing")
	_, err := f.admin.RbacV1().Roles("listing").Create(t.Context(), &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "viewer"}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{"muster.giantswarm.io"}, Resources: []string{"mcpservers"}, Verbs: []string{"list"}}}}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = f.admin.RbacV1().RoleBindings("listing").Create(t.Context(), &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "viewer"}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "viewer"}, Subjects: []rbacv1.Subject{{Kind: "User", APIGroup: rbacv1.GroupName, Name: "oidc:viewer"}}}, metav1.CreateOptions{})
	require.NoError(t, err)
	model("legacy", map[string]any{"provider": "Anthropic", "apiKeySecret": "tenant-credential-legacy"}) // #nosec G101 -- Secret names, not credentials.
	f.service.lists.seed(t.Context())

	creation := f.request("listed", "alice")
	creation.Namespace = "listing"
	saved, err := f.saveAs(t, "alice", f.open(t, creation).ID, values)
	require.NoError(t, err)
	name := saved.Secret
	model("sonnet", map[string]any{"provider": "Anthropic", "apiKeySecret": name})

	t.Run("a viewer signs in without an operation and sees every credential and what uses it", func(t *testing.T) {
		f.requestsMu.Lock()
		before := len(f.requests)
		f.requestsMu.Unlock()
		client := f.client(t)
		status, body := f.listLogin(t, client, "listing", "viewer")
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, string(body), "Organization credentials")
		status, credentials := f.listCredentials(t, client, "listing")
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, "listing", credentials.Namespace)
		require.Len(t, credentials.Credentials, 2)
		require.Equal(t, []ListedCredential{
			{Secret: "tenant-credential-legacy", Destinations: []string{"provider:Anthropic"}, Users: []CredentialUser{{Kind: "ModelConfig", Name: "legacy", Destination: "provider:Anthropic"}}}, // #nosec G101 -- Secret names, not credentials.
			{Secret: name, Destinations: []string{"https://provider.example.test"}, Users: []CredentialUser{{Kind: "ModelConfig", Name: "sonnet", Destination: "provider:Anthropic"}}},
		}, credentials.Credentials)

		f.requestsMu.Lock()
		defer f.requestsMu.Unlock()
		for _, request := range f.requests[before:] {
			require.NotContains(t, request, "/secrets", "listing reads no Secret")
		}
	})

	t.Run("someone who may not list the organization's connectors is refused", func(t *testing.T) {
		client := f.client(t)
		status, _ := f.listLogin(t, client, "listing", "mallory")
		require.Equal(t, http.StatusOK, status)
		status, _ = f.listCredentials(t, client, "listing")
		require.Equal(t, http.StatusForbidden, status)
		status, _ = f.listCredentials(t, f.client(t), "listing")
		require.Equal(t, http.StatusForbidden, status, "no session")
		status, _, _ = protocolRequest(t, f.client(t), http.MethodGet, f.standalone.URL+browserPrefix+"/api/v1/namespaces/listing/credentials", nil, nil)
		require.Equal(t, http.StatusForbidden, status, "not the page's own request")
	})

	t.Run("a namespace that is not an organization's is not listed", func(t *testing.T) {
		client := f.client(t)
		f.listLogin(t, client, "managers", "viewer")
		status, _ := f.listCredentials(t, client, "managers")
		require.Equal(t, http.StatusForbidden, status, "access is reviewed before the namespace is read")
		_, err := f.service.Credentials(t.Context(), Person{Issuer: f.idp.server.URL, Subject: "viewer"}, f.idp.token(t, "viewer", ""), "Not_A_Namespace")
		require.ErrorIs(t, err, errMalformedRequest)
	})
}
