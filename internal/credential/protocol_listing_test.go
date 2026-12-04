package credential

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/giantswarm/credential-api/destinations"
)

func (f *protocolFixture) signInForListing(t *testing.T, client *http.Client, namespace, subject string) (int, []byte) {
	t.Helper()
	f.idp.mu.Lock()
	f.idp.subject = subject
	f.idp.mu.Unlock()
	status, body, _ := protocolRequest(t, client, http.MethodGet, f.standalone.URL+listingSignInPath(namespace), nil, nil)
	return status, body
}

func (f *protocolFixture) listCredentials(t *testing.T, client *http.Client, namespace string) (int, CredentialListing) {
	t.Helper()
	status, body, _ := protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserPrefix+"/api/v1/namespaces/"+namespace+"/credentials", nil, readHeaders)
	var listing CredentialListing
	if status == http.StatusOK {
		require.NoError(t, json.Unmarshal(body, &listing), string(body))
	}
	return status, listing
}

func TestCredentialListing(t *testing.T) {
	f := protocolSetup(t)
	auditEntries := auditLog(t)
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
	model("legacy", map[string]any{"provider": "Anthropic", "apiKeySecret": "tenant-credential-legacy"}) // #nosec G101 -- Secret names, not values.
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
		status, body := f.signInForListing(t, client, "listing", "viewer")
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, string(body), "Organization credentials")
		status, listing := f.listCredentials(t, client, "listing")
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, "listing", listing.Namespace)
		require.Len(t, listing.Entries, 2)
		require.Equal(t, []CredentialEntry{
			{Secret: "tenant-credential-legacy", Destinations: []string{"provider:Anthropic"}, Consumers: []Consumer{{Kind: "ModelConfig", Name: "legacy", Destinations: []string{"provider:Anthropic"}}}}, // #nosec G101 -- Secret names, not values.
			{Secret: name, Destinations: []string{"https://provider.example.test"}, Consumers: []Consumer{{Kind: "ModelConfig", Name: "sonnet", Destinations: []string{"provider:Anthropic"}}}},
		}, listing.Entries)
		entries := auditEntries("", string(outcomeListed))
		require.NotEmpty(t, entries)
		require.Equal(t, "listing", entries[len(entries)-1]["namespace"])
		require.Equal(t, stepList, entries[len(entries)-1]["step"])

		f.requestsMu.Lock()
		defer f.requestsMu.Unlock()
		for _, request := range f.requests[before:] {
			require.NotContains(t, request, "/secrets", "listing reads no Secret")
		}
	})

	t.Run("all consumer kinds group and sort their credential destinations", func(t *testing.T) {
		_, err := consumers.Resource(mcpServers).Namespace("listing").Create(t.Context(), &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "muster.giantswarm.io/v1alpha1", "kind": "MCPServer", "metadata": map[string]any{"name": "connector"},
			// #nosec G101 -- Synthetic endpoints and a Secret name, never credential values.
			"spec": map[string]any{"url": "https://mcp.example.test/mcp", "auth": map[string]any{"authorizationServer": map[string]any{
				"issuer": "https://issuer.example.test", "tokenEndpoint": "https://token.example.test/token", "revocationEndpoint": "https://token.example.test/revoke",
				"clientCredentialsSecretRef": map[string]any{"name": name},
			}}},
		}}, metav1.CreateOptions{})
		require.NoError(t, err)
		for _, policyName := range []string{"z-last", "a-first"} {
			destinations := make([]any, 0, 3)
			for _, origin := range []string{"https://zeta.example.test", "https://alpha.example.test", "https://zeta.example.test"} {
				destinations = append(destinations, map[string]any{
					"origin":         origin,
					"authentication": map[string]any{"secretKeyRef": map[string]any{"name": name, "key": "api-key"}},
				})
			}
			_, err := consumers.Resource(egressPolicies).Namespace("listing").Create(t.Context(), &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "api.kagent.dev/v1alpha2", "kind": "EgressPolicy", "metadata": map[string]any{"name": policyName},
				"spec": map[string]any{"destinations": destinations},
			}}, metav1.CreateOptions{})
			require.NoError(t, err)
		}
		client := f.client(t)
		f.signInForListing(t, client, "listing", "viewer")
		status, listing := f.listCredentials(t, client, "listing")
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, []Consumer{
			{Kind: "EgressPolicy", Name: "a-first", Destinations: []string{"https://alpha.example.test", "https://zeta.example.test"}},
			{Kind: "EgressPolicy", Name: "z-last", Destinations: []string{"https://alpha.example.test", "https://zeta.example.test"}},
			{Kind: "MCPServer", Name: "connector", Destinations: []string{"https://issuer.example.test", "https://token.example.test"}},
			{Kind: "ModelConfig", Name: "sonnet", Destinations: []string{"provider:Anthropic"}},
		}, listing.Entries[1].Consumers)
		status, repeated := f.listCredentials(t, client, "listing")
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, listing, repeated)
	})

	t.Run("someone who may not list the organization's connectors is refused", func(t *testing.T) {
		client := f.client(t)
		status, _ := f.signInForListing(t, client, "listing", "mallory")
		require.Equal(t, http.StatusOK, status)
		f.requestsMu.Lock()
		before := len(f.requests)
		f.requestsMu.Unlock()
		status, _ = f.listCredentials(t, client, "listing")
		require.Equal(t, http.StatusForbidden, status)
		entries := auditEntries("", string(outcomeRefused))
		require.NotEmpty(t, entries)
		require.Equal(t, stepList, entries[len(entries)-1]["step"])
		require.Equal(t, "access review denied list on mcpservers", entries[len(entries)-1]["reason"])
		f.requestsMu.Lock()
		for _, request := range f.requests[before:] {
			require.NotContains(t, request, "/namespaces/", "refused access precedes privileged namespace and consumer reads")
		}
		f.requestsMu.Unlock()
		status, _ = f.listCredentials(t, f.client(t), "listing")
		require.Equal(t, http.StatusForbidden, status, "no session")
		status, _, _ = protocolRequest(t, f.client(t), http.MethodGet, f.standalone.URL+browserPrefix+"/api/v1/namespaces/listing/credentials", nil, nil)
		require.Equal(t, http.StatusForbidden, status, "not the page's own request")
	})

	t.Run("a namespace that is not an organization's is not listed", func(t *testing.T) {
		client := f.client(t)
		f.signInForListing(t, client, "managers", "viewer")
		status, _ := f.listCredentials(t, client, "managers")
		require.Equal(t, http.StatusForbidden, status, "access is reviewed before the namespace is read")
		_, err := f.service.ListCredentials(t.Context(), Person{Issuer: f.idp.server.URL, Subject: "viewer"}, f.idp.token(t, "viewer", ""), "Not_A_Namespace")
		require.ErrorIs(t, err, errMalformedRequest)
	})

	t.Run("a listing session cannot confirm another person's operation", func(t *testing.T) {
		creation := f.request("listing-owner-check", "alice")
		operation := f.open(t, creation)
		client := f.client(t)
		f.signInForListing(t, client, "listing", "viewer")
		status, _, _ := protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserAPI+"/"+operation.ID, nil, readHeaders)
		require.Equal(t, http.StatusForbidden, status)
	})

	t.Run("membership is checked again for an existing session", func(t *testing.T) {
		client := f.client(t)
		f.signInForListing(t, client, "listing", "viewer")
		status, _ := f.listCredentials(t, client, "listing")
		require.Equal(t, http.StatusOK, status)
		require.NoError(t, f.admin.RbacV1().RoleBindings("listing").Delete(t.Context(), "viewer", metav1.DeleteOptions{}))
		require.Eventually(t, func() bool {
			status, _ := f.listCredentials(t, client, "listing")
			return status == http.StatusForbidden
		}, 5*time.Second, 50*time.Millisecond)
	})
}

func TestThePlatformPublicNamespaceIsListedToWhoeverMayUpdateItsConnectors(t *testing.T) {
	f := protocolSetup(t, func(configuration *Config) {
		configuration.NamespaceSelector = &metav1.LabelSelector{MatchLabels: map[string]string{testServedLabel: "true"}}
		configuration.OwnerLabels = OwnerLabels{Name: testOwnerLabel, UID: testOwnerUIDLabel}
		configuration.ListingAccess = testListingAccess
	})
	f.installConsumerKinds(t)
	for name, labels := range map[string]map[string]string{
		"public-agents": {testServedLabel: "true"},
		"owned":         {testServedLabel: "true", testOwnerLabel: "example", testOwnerUIDLabel: "owner-uid"},
		"components":    {testOwnerLabel: "example", testOwnerUIDLabel: "owner-uid"},
	} {
		_, err := f.admin.CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}, metav1.CreateOptions{})
		require.NoError(t, err)
		for role, verbs := range map[string][]string{"viewer": {"list"}, "admin": {"list", "update"}} {
			_, err := f.admin.RbacV1().Roles(name).Create(t.Context(), &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: role}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{testListingAccess.Group}, Resources: []string{testListingAccess.Resource}, Verbs: verbs}}}, metav1.CreateOptions{})
			require.NoError(t, err)
			_, err = f.admin.RbacV1().RoleBindings(name).Create(t.Context(), &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: role}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: role}, Subjects: []rbacv1.Subject{{Kind: "User", APIGroup: rbacv1.GroupName, Name: "oidc:" + role}}}, metav1.CreateOptions{})
			require.NoError(t, err)
		}
	}
	for _, test := range []struct {
		namespace, subject string
		status             int
	}{
		{"public-agents", "admin", http.StatusOK},
		{"public-agents", "viewer", http.StatusForbidden},
		{"owned", "viewer", http.StatusOK},
		{"components", "admin", http.StatusNotFound},
		{"tenant", "admin", http.StatusForbidden},
	} {
		t.Run(test.namespace+" as "+test.subject, func(t *testing.T) {
			client := f.client(t)
			f.signInForListing(t, client, test.namespace, test.subject)
			status, listing := f.listCredentials(t, client, test.namespace)
			require.Equal(t, test.status, status)
			if status == http.StatusOK {
				require.Equal(t, test.namespace, listing.Namespace)
			}
		})
	}
	t.Run("seeding follows the selector", func(t *testing.T) {
		f.service.lists.seed(t.Context())
		for namespace, seeded := range map[string]bool{"public-agents": true, "owned": true, "components": false, "tenant": false} {
			_, err := f.admin.CoreV1().ConfigMaps(namespace).Get(t.Context(), destinations.ConfigMapName, metav1.GetOptions{})
			require.Equal(t, seeded, err == nil, namespace)
		}
	})
}
