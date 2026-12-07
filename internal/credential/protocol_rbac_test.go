package credential

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/giantswarm/credential-api/client"
)

func TestManagerAuthenticationRejectsAHumanTokenForItsAudience(t *testing.T) {
	f := protocolSetup(t)
	configuration := f.service.configuration
	configuration.Audience = "kubernetes"
	service, err := New(configuration, f.base)
	require.NoError(t, err)
	token := f.idp.token(t, "alice", "")
	review, err := f.admin.AuthenticationV1().TokenReviews().Create(t.Context(), &authenticationv1.TokenReview{Spec: authenticationv1.TokenReviewSpec{Token: token, Audiences: []string{configuration.Audience}}}, metav1.CreateOptions{})
	require.NoError(t, err)
	require.True(t, review.Status.Authenticated, "the cluster accepts the human token for this audience")
	logged := auditLog(t)
	_, err = service.AuthenticateManager(t.Context(), token)
	require.ErrorIs(t, err, errManagerUnauthenticated)
	refusals := logged("", string(outcomeRefusedManager))
	require.NotEmpty(t, refusals)
	require.Equal(t, "token identity is not a ServiceAccount with a UID", refusals[len(refusals)-1]["reason"])
}

// TestManagersAreAuthorizedByRBACInTheTargetNamespace covers who may open, read and save
// operations: Kubernetes RBAC on credential.giantswarm.io operations in the namespace the
// operation targets, and the opening manager's identity for everything after.
func TestManagersAreAuthorizedByRBACInTheTargetNamespace(t *testing.T) {
	f := protocolSetup(t)
	models := f.managerClient(t, f.managerToken)
	connectors := f.managerClient(t, f.otherToken)
	values := map[string]json.RawMessage{"client_id": json.RawMessage(`"synthetic-id"`), "client_secret": json.RawMessage(`"` + sentinel + `"`), "file": json.RawMessage(`"synthetic-file"`)}
	in := func(name, namespace string) client.Request {
		creation := f.request(name, "alice")
		creation.Namespace = namespace
		return clientRequest(t, creation)
	}
	refusedManager := func(t *testing.T, err error) {
		t.Helper()
		var problem *client.Error
		require.ErrorAs(t, err, &problem)
		require.Equal(t, http.StatusForbidden, problem.Status)
	}

	t.Run("a RoleBinding scopes a manager to its namespace", func(t *testing.T) {
		logged := auditLog(t)
		f.servedNamespace(t, "scoped", true, "connectors")
		_, err := models.Open(t.Context(), in("scoped-models", "scoped"))
		refusedManager(t, err)
		refusals := logged("", string(outcomeRefusedManager))
		require.Equal(t, "access review denied create on operations", refusals[len(refusals)-1]["reason"])
		require.Equal(t, "scoped", refusals[len(refusals)-1]["namespace"])
		opened, err := connectors.Open(t.Context(), in("scoped-connectors", "scoped"))
		require.NoError(t, err, "the manager bound there opens it")
		require.Equal(t, client.StatePending, opened.State)
		_, err = models.Open(t.Context(), in("missing", "missing"))
		refusedManager(t, err)
		require.NotErrorIs(t, err, client.ErrNotFound, "a manager learns nothing of a namespace it may not use")
	})

	t.Run("a Role with resourceNames scopes a manager to named Secrets", func(t *testing.T) {
		logged := auditLog(t)
		f.servedNamespace(t, "named", true)
		named := f.managerClient(t, f.manager(t, "named", "credential-api"))
		allowed := f.request("named-allowed", "alice")
		allowed.Namespace = "named"
		_, err := f.admin.RbacV1().Roles("named").Create(t.Context(), &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "named-manager"}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{"credential.giantswarm.io"}, Resources: []string{"operations"}, Verbs: []string{"create"}, ResourceNames: []string{allowed.Secret}}}}, metav1.CreateOptions{})
		require.NoError(t, err)
		_, err = f.admin.RbacV1().RoleBindings("named").Create(t.Context(), &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "named-manager"}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "named-manager"}, Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "named", Namespace: "managers"}}}, metav1.CreateOptions{})
		require.NoError(t, err)
		var opened client.Status
		require.Eventually(t, func() bool {
			opened, err = named.Open(t.Context(), clientRequest(t, allowed))
			return err == nil
		}, 5*time.Second, 50*time.Millisecond, "the Secret the Role names")
		other := f.request("named-other", "alice")
		other.Namespace = "named"
		_, err = named.Open(t.Context(), clientRequest(t, other))
		refusedManager(t, err)
		refusals := logged("", string(outcomeRefusedManager))
		require.Equal(t, other.Secret, refusals[len(refusals)-1]["secret"])
		require.Equal(t, "access review denied create on operations", refusals[len(refusals)-1]["reason"])

		status, err := named.Status(t.Context(), opened.ID)
		require.NoError(t, err, "reading the operation reviews the same name")
		require.Equal(t, client.StatePending, status.State)
		saved, err := f.saveAs(t, "alice", opened.ID, values)
		require.NoError(t, err, "the person's link works while the manager may use the name")
		require.Equal(t, complete, saved.State)
		require.True(t, strings.HasPrefix(saved.Secret, allowed.Secret+"-"), "a create's access review names its stem")
	})

	t.Run("a ClusterRoleBinding lets a manager into every served namespace", func(t *testing.T) {
		everywhere := f.managerClient(t, f.manager(t, "everywhere", "credential-api"))
		f.servedNamespace(t, "anywhere", true)
		_, err := everywhere.Open(t.Context(), in("before-binding", "anywhere"))
		refusedManager(t, err)
		_, err = f.admin.RbacV1().ClusterRoleBindings().Create(t.Context(), &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "everywhere"}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: managerRole}, Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "everywhere", Namespace: "managers"}}}, metav1.CreateOptions{})
		require.NoError(t, err)
		require.Eventually(t, func() bool {
			_, err := everywhere.Open(t.Context(), in("after-binding", "anywhere"))
			return err == nil
		}, 5*time.Second, 50*time.Millisecond)
		_, err = everywhere.Open(t.Context(), in("in-tenant", "tenant"))
		require.NoError(t, err)
	})

	t.Run("an operation belongs to the manager that opened it", func(t *testing.T) {
		f.servedNamespace(t, "shared", true, "models", "connectors")
		creation := f.commitRequest("shared", "alice")
		creation.Namespace = "shared"
		opened, err := models.Open(t.Context(), clientRequest(t, creation))
		require.NoError(t, err)
		_, err = connectors.Status(t.Context(), opened.ID)
		require.ErrorIs(t, err, client.ErrNotFound, "another manager bound in the same namespace")
		status, _, _ := protocolRequest(t, f.client(t), http.MethodPost, f.standalone.URL+managerAPI+"/"+opened.ID+"/cancel", nil, map[string]string{"Authorization": "Bearer " + f.otherToken})
		require.Equal(t, http.StatusNotFound, status)
		_, err = f.commitSave(t, f.service, "alice", opened.ID, values)
		require.NoError(t, err)
		_, err = connectors.FetchFile(t.Context(), opened.ID)
		require.ErrorIs(t, err, client.ErrNotFound)
		file, err := models.FetchFile(t.Context(), opened.ID)
		require.NoError(t, err)
		require.ErrorIs(t, connectors.AcknowledgeFile(t.Context(), opened.ID, file.ETag), client.ErrNotFound)
		require.NoError(t, models.AcknowledgeFile(t.Context(), opened.ID, file.ETag))
		reopened, err := connectors.Open(t.Context(), clientRequest(t, creation))
		require.NoError(t, err)
		require.NotEqual(t, opened.ID, reopened.ID, "the same request from another manager is another operation")
	})

	t.Run("revoking the binding stops the manager's operations", func(t *testing.T) {
		f.servedNamespace(t, "revoked", true, "models")
		opened, err := models.Open(t.Context(), in("revoked", "revoked"))
		require.NoError(t, err)
		require.NoError(t, f.admin.RbacV1().RoleBindings("revoked").Delete(t.Context(), "credential-managers", metav1.DeleteOptions{}))
		require.Eventually(t, func() bool {
			_, err := models.Status(t.Context(), opened.ID)
			var problem *client.Error
			return errors.As(err, &problem) && problem.Status == http.StatusForbidden
		}, 5*time.Second, 50*time.Millisecond)
		person, token := Person{Issuer: f.idp.server.URL, Subject: "alice"}, f.idp.token(t, "alice", "")
		_, err = f.service.Confirmation(t.Context(), person, token, opened.ID)
		require.ErrorIs(t, err, errOperationGone, "the person's link no longer saves for a revoked manager")
	})

	t.Run("a recreated ServiceAccount cannot collect an earlier account's file", func(t *testing.T) {
		f.servedNamespace(t, "account-identity", true, "disposable")
		original := f.managerClient(t, f.manager(t, "disposable", "credential-api"))
		creation := f.commitRequest("account-identity", "alice")
		creation.Namespace = "account-identity"
		opened, err := original.Open(t.Context(), clientRequest(t, creation))
		require.NoError(t, err)
		_, err = f.commitSave(t, f.service, "alice", opened.ID, values)
		require.NoError(t, err)
		_, err = original.FetchFile(t.Context(), opened.ID)
		require.NoError(t, err)
		require.NoError(t, f.admin.CoreV1().ServiceAccounts("managers").Delete(t.Context(), "disposable", metav1.DeleteOptions{}))
		recreated := f.managerClient(t, f.manager(t, "disposable", "credential-api"))
		_, err = recreated.Status(t.Context(), opened.ID)
		require.ErrorIs(t, err, client.ErrNotFound)
		_, err = recreated.FetchFile(t.Context(), opened.ID)
		require.ErrorIs(t, err, client.ErrNotFound)
		reopened, err := recreated.Open(t.Context(), clientRequest(t, creation))
		require.NoError(t, err, "the recreated account's retry is its own operation")
		require.NotEqual(t, opened.ID, reopened.ID)
		require.Equal(t, client.StatePending, reopened.State)
		stored, err := f.service.store.read(t.Context(), opened.ID)
		require.NoError(t, err)
		require.Equal(t, complete, stored.State, "the earlier account's operation is left as it was")
		_, err = recreated.FetchFile(t.Context(), opened.ID)
		require.ErrorIs(t, err, client.ErrNotFound)
	})
}

// TestNamespacesAreServedBySelectorAndBoundByUID covers which namespaces take operations.
func TestNamespacesAreServedBySelectorAndBoundByUID(t *testing.T) {
	f := protocolSetup(t)
	models := f.managerClient(t, f.managerToken)
	open := func(namespace string) error {
		creation := f.request("in-"+namespace, "alice")
		creation.Namespace = namespace
		_, err := models.Open(t.Context(), clientRequest(t, creation))
		return err
	}

	t.Run("a selected namespace opens", func(t *testing.T) {
		require.NoError(t, open("tenant"))
	})
	t.Run("a namespace the selector does not select is not served", func(t *testing.T) {
		_, err := f.admin.CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "unselected", Labels: map[string]string{testServedLabel: "false"}}}, metav1.CreateOptions{})
		require.NoError(t, err)
		f.bindManagers(t, "unselected", "models")
		err = open("unselected")
		require.ErrorIs(t, err, client.ErrNamespaceNotServed)
		var problem *client.Error
		require.ErrorAs(t, err, &problem)
		require.Equal(t, http.StatusForbidden, problem.Status)
		require.Equal(t, namespaceNotServedType, problem.Type)
		require.NotErrorIs(t, err, client.ErrNotFound)
	})
	t.Run("a namespace that stops being selected refuses the save", func(t *testing.T) {
		f.servedNamespace(t, "deselected", true, "models")
		creation := f.request("deselected", "alice")
		creation.Namespace = "deselected"
		operation := f.open(t, creation)
		namespace, err := f.admin.CoreV1().Namespaces().Get(t.Context(), "deselected", metav1.GetOptions{})
		require.NoError(t, err)
		namespace.Labels[testServedLabel] = "false"
		_, err = f.admin.CoreV1().Namespaces().Update(t.Context(), namespace, metav1.UpdateOptions{})
		require.NoError(t, err)
		_, err = f.saveAs(t, "alice", operation.ID, map[string]json.RawMessage{"client_id": json.RawMessage(`"id"`), "client_secret": json.RawMessage(`"secret"`), "file": json.RawMessage(`"file"`)})
		require.ErrorIs(t, err, errNamespaceNotServed)
	})
	t.Run("an operation binds the namespace UID only", func(t *testing.T) {
		operation := f.open(t, f.request("bound-uid", "alice"))
		namespace, err := f.admin.CoreV1().Namespaces().Get(t.Context(), "tenant", metav1.GetOptions{})
		require.NoError(t, err)
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		require.Equal(t, string(namespace.UID), stored.NamespaceUID)
		stored.NamespaceUID = "00000000-0000-0000-0000-000000000000"
		require.NoError(t, f.service.store.put(t.Context(), stored))
		_, err = f.saveAs(t, "alice", operation.ID, map[string]json.RawMessage{"client_id": json.RawMessage(`"id"`), "client_secret": json.RawMessage(`"secret"`), "file": json.RawMessage(`"file"`)})
		require.ErrorIs(t, err, errOperationChanged, "a namespace recreated under the same name is another namespace")
	})
}

func TestJSONFileSyntaxAndSchemaRejectionThroughTheProtocol(t *testing.T) {
	f := protocolSetup(t)
	creation := f.request("json-key", "alice")
	creation.Fields = Fields{Type: "object", Properties: map[string]Field{"key.json": {Type: fieldTypeFile, WriteOnly: true, ContentMediaType: mediaTypeJSON}}, Required: []string{"key.json"}}
	operation := f.open(t, creation)
	file := func(content string) map[string]json.RawMessage {
		encoded, err := json.Marshal(content)
		require.NoError(t, err)
		return map[string]json.RawMessage{"key.json": encoded}
	}
	confirmation, err := f.service.Confirmation(t.Context(), Person{Issuer: f.idp.server.URL, Subject: "alice"}, f.idp.token(t, "alice", ""), operation.ID)
	require.NoError(t, err)
	require.Equal(t, mediaTypeJSON, confirmation.Fields.Properties["key.json"].ContentMediaType)
	for _, invalid := range []string{`not JSON`, `{`, `{} {}`} {
		_, err := f.saveAs(t, "alice", operation.ID, file(invalid))
		require.ErrorIs(t, err, errMalformedRequest)
	}
	saved, err := f.saveAs(t, "alice", operation.ID, file(`{"type":"service_account","client_email":"a@example.test","private_key":"synthetic"}`))
	require.NoError(t, err)
	require.Equal(t, complete, saved.State)
	written, err := f.admin.CoreV1().Secrets("tenant").Get(t.Context(), saved.Secret, metav1.GetOptions{})
	require.NoError(t, err)
	require.JSONEq(t, `{"type":"service_account","client_email":"a@example.test","private_key":"synthetic"}`, string(written.Data["key.json"]))

	definitions := map[string]any{"level0": true}
	for depth := 1; depth <= 30; depth++ {
		reference := map[string]any{"$ref": fmt.Sprintf("#/$defs/level%d", depth-1)}
		definitions[fmt.Sprintf("level%d", depth)] = map[string]any{"allOf": []any{reference, reference}}
	}
	encoded, err := json.Marshal(creation) // #nosec G117 -- The secret field is a fixture Secret name, never a credential value.
	require.NoError(t, err)
	var refused map[string]any
	require.NoError(t, json.Unmarshal(encoded, &refused))
	refused["requestId"] = "schema-with-repeated-references"
	property := refused["fields"].(map[string]any)["properties"].(map[string]any)["key.json"].(map[string]any)
	property["contentSchema"] = map[string]any{"$defs": definitions, "$ref": "#/$defs/level30"}
	status, body, _ := protocolRequest(t, f.client(t), http.MethodPost, f.standalone.URL+"/v1/operations", refused, map[string]string{"Authorization": "Bearer " + f.managerToken})
	require.Equal(t, http.StatusUnprocessableEntity, status, string(body))
	require.Contains(t, string(body), "contentSchema")
}
