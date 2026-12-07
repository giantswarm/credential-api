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

// listingProblem is the problem details of a refused listing.
func (f *protocolFixture) listingProblem(t *testing.T, client *http.Client, namespace string) map[string]any {
	t.Helper()
	status, body, headers := protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserPrefix+"/api/v1/namespaces/"+namespace+"/credentials", nil, readHeaders)
	require.GreaterOrEqual(t, status, http.StatusBadRequest, string(body))
	require.Equal(t, "application/problem+json", headers.Get("Content-Type"))
	var problem map[string]any
	require.NoError(t, json.Unmarshal(body, &problem), string(body))
	return problem
}

func notServed(t *testing.T, problem map[string]any) {
	t.Helper()
	require.Equal(t, namespaceNotServedType, problem["type"], problem)
	require.Equal(t, "Namespace not served", problem["title"])
	require.InDelta(t, http.StatusForbidden, problem["status"], 0)
}

// bindViewer lets subject list credentials in namespace through a RoleBinding of the viewer role.
func (f *protocolFixture) bindViewer(t *testing.T, namespace, subject string) {
	t.Helper()
	_, err := f.admin.RbacV1().RoleBindings(namespace).Create(t.Context(), &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "viewer-" + subject}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: viewerRole}, Subjects: []rbacv1.Subject{{Kind: "User", APIGroup: rbacv1.GroupName, Name: "oidc:" + subject}}}, metav1.CreateOptions{})
	require.NoError(t, err)
}

func TestCredentialListing(t *testing.T) {
	f := protocolSetup(t)
	auditEntries := auditLog(t)
	values := map[string]json.RawMessage{"client_id": json.RawMessage(`"synthetic-id"`), "client_secret": json.RawMessage(`"` + sentinel + `"`), "file": json.RawMessage(`"synthetic-file"`)}
	f.servedNamespace(t, "listing", true, "models")
	f.bindViewer(t, "listing", "viewer")
	list, err := f.admin.CoreV1().ConfigMaps("listing").Get(t.Context(), destinations.ConfigMapName, metav1.GetOptions{})
	require.NoError(t, err)
	list.Data = map[string]string{"registered-by-the-platform": "opaque:one,https://api.example.test", "no-destination": ""} // #nosec G101 -- Secret names, not values.
	_, err = f.admin.CoreV1().ConfigMaps("listing").Update(t.Context(), list, metav1.UpdateOptions{})
	require.NoError(t, err)

	creation := f.request("listed", "alice")
	creation.Namespace = "listing"
	saved, err := f.saveAs(t, "alice", f.open(t, creation).ID, values)
	require.NoError(t, err)
	name := saved.Secret

	t.Run("a viewer signs in without an operation and sees the list's entries as stored", func(t *testing.T) {
		f.requestsMu.Lock()
		before := len(f.requests)
		f.requestsMu.Unlock()
		client := f.client(t)
		status, body := f.signInForListing(t, client, "listing", "viewer")
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, string(body), "Namespace credentials")
		status, listing := f.listCredentials(t, client, "listing")
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, CredentialListing{Namespace: "listing", Entries: []CredentialEntry{
			{Secret: "no-destination", Destinations: []string{}},
			{Secret: "registered-by-the-platform", Destinations: []string{"opaque:one", "https://api.example.test"}}, // #nosec G101 -- Secret names, not values.
			{Secret: name, Destinations: []string{"https://provider.example.test"}},
		}}, listing)
		entries := auditEntries("", string(outcomeListed))
		require.NotEmpty(t, entries)
		require.Equal(t, "listing", entries[len(entries)-1]["namespace"])
		require.Equal(t, stepList, entries[len(entries)-1]["step"])

		f.requestsMu.Lock()
		defer f.requestsMu.Unlock()
		for _, request := range f.requests[before:] {
			require.NotContains(t, request, "/secrets", "listing reads no Secret")
			if request[:4] == "GET " && request != "GET /api/v1/namespaces/listing" && request != "GET /api/v1/namespaces/listing/configmaps/"+destinations.ConfigMapName {
				require.Contains(t, request, "/agent-platform-credential-api/", "listing reads the namespace and its list, nothing else: %s", request)
			}
		}
	})

	t.Run("someone who may not list credentials is refused before the namespace is read", func(t *testing.T) {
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
		require.Equal(t, "access review denied list on credentials", entries[len(entries)-1]["reason"])
		f.requestsMu.Lock()
		for _, request := range f.requests[before:] {
			require.NotContains(t, request, "/namespaces/listing", "refused access precedes the namespace's reads")
		}
		f.requestsMu.Unlock()
		status, _ = f.listCredentials(t, f.client(t), "listing")
		require.Equal(t, http.StatusForbidden, status, "no session")
		status, _, _ = protocolRequest(t, f.client(t), http.MethodGet, f.standalone.URL+browserPrefix+"/api/v1/namespaces/listing/credentials", nil, nil)
		require.Equal(t, http.StatusForbidden, status, "not the page's own request")
	})

	t.Run("a namespace the selector does not select is not listed", func(t *testing.T) {
		_, err := f.admin.CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "unselected"}}, metav1.CreateOptions{})
		require.NoError(t, err)
		f.bindViewer(t, "unselected", "viewer")
		client := f.client(t)
		f.signInForListing(t, client, "unselected", "viewer")
		require.Eventually(t, func() bool {
			status, _ := f.listCredentials(t, client, "unselected")
			return status == http.StatusForbidden
		}, 5*time.Second, 50*time.Millisecond, "a viewer there still sees nothing")
		notServed(t, f.listingProblem(t, client, "unselected"))
		status, _ := f.listCredentials(t, client, "managers")
		require.Equal(t, http.StatusForbidden, status, "access is reviewed before the namespace is read")
		_, err = f.service.ListCredentials(t.Context(), Person{Issuer: f.idp.server.URL, Subject: "viewer"}, f.idp.token(t, "viewer", ""), "Not_A_Namespace")
		require.ErrorIs(t, err, errMalformedRequest)
	})

	t.Run("a missing or deleted namespace is not served", func(t *testing.T) {
		_, err := f.admin.RbacV1().ClusterRoleBindings().Create(t.Context(), &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "everywhere-viewer"}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: viewerRole}, Subjects: []rbacv1.Subject{{Kind: "User", APIGroup: rbacv1.GroupName, Name: "oidc:everywhere"}}}, metav1.CreateOptions{})
		require.NoError(t, err)
		f.servedNamespace(t, "listing-deleted", true)
		require.NoError(t, f.admin.CoreV1().Namespaces().Delete(t.Context(), "listing-deleted", metav1.DeleteOptions{}))
		for _, namespace := range []string{"listing-missing", "listing-deleted"} {
			client := f.client(t)
			f.signInForListing(t, client, namespace, "everywhere")
			require.Eventually(t, func() bool {
				status, _ := f.listCredentials(t, client, namespace)
				return status == http.StatusForbidden
			}, 5*time.Second, 50*time.Millisecond, namespace)
			notServed(t, f.listingProblem(t, client, namespace))
		}
	})

	t.Run("a served namespace without its list has no entries", func(t *testing.T) {
		f.servedNamespace(t, "listing-empty", false)
		f.bindViewer(t, "listing-empty", "viewer")
		client := f.client(t)
		f.signInForListing(t, client, "listing-empty", "viewer")
		require.Eventually(t, func() bool {
			status, listing := f.listCredentials(t, client, "listing-empty")
			return status == http.StatusOK && listing.Namespace == "listing-empty" && len(listing.Entries) == 0
		}, 5*time.Second, 50*time.Millisecond)
	})

	t.Run("a listing session cannot confirm another person's operation", func(t *testing.T) {
		operation := f.open(t, f.request("listing-owner-check", "alice"))
		client := f.client(t)
		f.signInForListing(t, client, "listing", "viewer")
		status, _, _ := protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserAPI+"/"+operation.ID, nil, readHeaders)
		require.Equal(t, http.StatusForbidden, status)
	})

	t.Run("access is checked again for an existing session", func(t *testing.T) {
		client := f.client(t)
		f.signInForListing(t, client, "listing", "viewer")
		status, _ := f.listCredentials(t, client, "listing")
		require.Equal(t, http.StatusOK, status)
		require.NoError(t, f.admin.RbacV1().RoleBindings("listing").Delete(t.Context(), "viewer-viewer", metav1.DeleteOptions{}))
		require.Eventually(t, func() bool {
			status, _ := f.listCredentials(t, client, "listing")
			return status == http.StatusForbidden
		}, 5*time.Second, 50*time.Millisecond)
	})
}
