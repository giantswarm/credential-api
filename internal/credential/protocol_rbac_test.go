package credential

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	authenticationv1 "k8s.io/api/authentication/v1"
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
	token := f.idp.token(t, "alice", "", "credential-api", "kubernetes")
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
		f.credentialNamespace(t, "scoped", "connectors")
		_, err := models.Open(t.Context(), in("scoped-models", "scoped"))
		refusedManager(t, err)
		refusals := logged("", string(outcomeRefusedManager))
		require.Equal(t, "access review denied create on operations", refusals[len(refusals)-1]["reason"])
		require.Equal(t, "scoped", refusals[len(refusals)-1]["namespace"])
		opened, err := connectors.Open(t.Context(), in("scoped-connectors", "scoped"))
		require.NoError(t, err, "the manager bound there opens it")
		require.Equal(t, pending, clientPhase(opened))
		_, err = models.Open(t.Context(), in("missing", "missing"))
		refusedManager(t, err)
		require.NotErrorIs(t, err, client.ErrNotFound, "a manager learns nothing of a namespace it may not use")
	})

	t.Run("a Role with resourceNames grants no create, as in Kubernetes", func(t *testing.T) {
		logged := auditLog(t)
		f.credentialNamespace(t, "named")
		named := f.managerClient(t, f.manager(t, "named", "credential-api"))
		request := f.request("named", "alice")
		request.Namespace = "named"
		_, err := f.admin.RbacV1().Roles("named").Create(t.Context(), &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "named-manager"}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{"credential.giantswarm.io"}, Resources: []string{"operations"}, Verbs: []string{"create"}, ResourceNames: []string{request.GenerateName}}}}, metav1.CreateOptions{})
		require.NoError(t, err)
		_, err = f.admin.RbacV1().RoleBindings("named").Create(t.Context(), &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "named-manager"}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "named-manager"}, Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "named", Namespace: "managers"}}}, metav1.CreateOptions{})
		require.NoError(t, err)
		// Refused before and after the RBAC cache holds the Role.
		require.Never(t, func() bool {
			_, err = named.Open(t.Context(), clientRequest(t, request))
			return err == nil
		}, time.Second, 100*time.Millisecond, "the review names no resource, so resourceNames never match")
		refusedManager(t, err)
		refusals := logged("", string(outcomeRefusedManager))
		require.Equal(t, request.GenerateName, refusals[len(refusals)-1]["secret"])
		require.Equal(t, "access review denied create on operations", refusals[len(refusals)-1]["reason"])
	})

	t.Run("a ClusterRoleBinding lets a manager into every namespace", func(t *testing.T) {
		everywhere := f.managerClient(t, f.manager(t, "everywhere", "credential-api"))
		f.credentialNamespace(t, "anywhere")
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
		f.credentialNamespace(t, "shared", "models", "connectors")
		creation := f.commitRequest("shared", "alice")
		creation.Namespace = "shared"
		opened, err := models.Open(t.Context(), clientRequest(t, creation))
		require.NoError(t, err)
		_, err = connectors.Status(t.Context(), opened.ID)
		require.ErrorIs(t, err, client.ErrNotFound, "another manager bound in the same namespace")
		cancelled, _, _ := protocolRequest(t, f.client(t), http.MethodPost, f.standalone.URL+managerAPI+"/"+opened.ID+"/cancel", nil, map[string]string{"Authorization": "Bearer " + f.otherToken})
		require.Equal(t, http.StatusNotFound, cancelled)
		_, err = f.commitSave(t, f.service, "alice", opened.ID, values)
		require.NoError(t, err)
		_, err = connectors.Status(t.Context(), opened.ID)
		require.ErrorIs(t, err, client.ErrNotFound, "another manager bound in the same namespace gets no file")
		status, err := models.Status(t.Context(), opened.ID)
		require.NoError(t, err)
		require.NotEmpty(t, status.File)
		reopened, err := connectors.Open(t.Context(), clientRequest(t, creation))
		require.NoError(t, err)
		require.NotEqual(t, opened.ID, reopened.ID, "the same request from another manager is another operation")
	})

	t.Run("revoking the binding stops the manager's operations", func(t *testing.T) {
		f.credentialNamespace(t, "revoked", "models")
		opened, err := models.Open(t.Context(), in("revoked", "revoked"))
		require.NoError(t, err)
		require.NoError(t, f.admin.RbacV1().RoleBindings("revoked").Delete(t.Context(), "credential-managers", metav1.DeleteOptions{}))
		require.Eventually(t, func() bool {
			_, err := models.Status(t.Context(), opened.ID)
			var problem *client.Error
			return errors.As(err, &problem) && problem.Status == http.StatusForbidden
		}, 5*time.Second, 50*time.Millisecond)
		person, token := Person{Issuer: f.idp.server.URL, Subject: "alice"}, as("alice")
		_, err = f.service.Confirmation(t.Context(), person, token, opened.ID)
		require.ErrorIs(t, err, errOperationGone, "the person's link no longer saves for a revoked manager")
	})

	t.Run("a recreated ServiceAccount cannot collect an earlier account's file", func(t *testing.T) {
		f.credentialNamespace(t, "account-identity", "disposable")
		original := f.managerClient(t, f.manager(t, "disposable", "credential-api"))
		creation := f.commitRequest("account-identity", "alice")
		creation.Namespace = "account-identity"
		opened, err := original.Open(t.Context(), clientRequest(t, creation))
		require.NoError(t, err)
		_, err = f.commitSave(t, f.service, "alice", opened.ID, values)
		require.NoError(t, err)
		collected, err := original.Status(t.Context(), opened.ID)
		require.NoError(t, err)
		require.NotEmpty(t, collected.File)
		require.NoError(t, f.admin.CoreV1().ServiceAccounts("managers").Delete(t.Context(), "disposable", metav1.DeleteOptions{}))
		recreated := f.managerClient(t, f.manager(t, "disposable", "credential-api"))
		_, err = recreated.Status(t.Context(), opened.ID)
		require.ErrorIs(t, err, client.ErrNotFound)
		reopened, err := recreated.Open(t.Context(), clientRequest(t, creation))
		require.NoError(t, err, "the recreated account's retry is its own operation")
		require.NotEqual(t, opened.ID, reopened.ID)
		require.Equal(t, pending, clientPhase(reopened))
		stored, err := f.service.store.read(t.Context(), opened.ID)
		require.NoError(t, err)
		require.Equal(t, complete, stored.State, "the earlier account's operation is left as it was")
	})
}

func TestJSONFileSyntaxAndContentSchemaThroughTheProtocol(t *testing.T) {
	f := protocolSetup(t)
	creation := f.request("json-key", "alice")
	creation.Fields = Fields{Type: "object", Properties: map[string]Field{"key.json": {Type: fieldTypeString, WriteOnly: true, ContentMediaType: mediaTypeJSON}}, Required: []string{"key.json"}}
	operation := f.open(t, creation)
	file := func(content string) map[string]json.RawMessage {
		encoded, err := json.Marshal(content)
		require.NoError(t, err)
		return map[string]json.RawMessage{"key.json": encoded}
	}
	confirmation, err := f.service.Confirmation(t.Context(), Person{Issuer: f.idp.server.URL, Subject: "alice"}, as("alice"), operation.ID)
	require.NoError(t, err)
	require.Equal(t, mediaTypeJSON, confirmation.Fields.Properties["key.json"].ContentMediaType)
	for _, invalid := range []string{`not JSON`, `{`, `{} {}`} {
		_, err := f.saveAs(t, "alice", operation.ID, file(invalid))
		require.ErrorIs(t, err, errMalformedRequest)
	}
	saved, err := f.saveAs(t, "alice", operation.ID, file(`{"type":"service_account","client_email":"a@example.test","private_key":"synthetic"}`))
	require.NoError(t, err)
	require.Equal(t, complete, phase(saved.Conditions))
	written, err := f.admin.CoreV1().Secrets("tenant").Get(t.Context(), saved.Name, metav1.GetOptions{})
	require.NoError(t, err)
	require.JSONEq(t, `{"type":"service_account","client_email":"a@example.test","private_key":"synthetic"}`, string(written.Data["key.json"]))

	definitions := map[string]any{"level0": true}
	for depth := 1; depth <= 30; depth++ {
		reference := map[string]any{"$ref": fmt.Sprintf("#/$defs/level%d", depth-1)}
		definitions[fmt.Sprintf("level%d", depth)] = map[string]any{"allOf": []any{reference, reference}}
	}
	encoded, err := json.Marshal(creation)
	require.NoError(t, err)
	var refused map[string]any
	require.NoError(t, json.Unmarshal(encoded, &refused))
	refused["requestId"] = "schema-with-repeated-references"
	property := refused["fields"].(map[string]any)["properties"].(map[string]any)["key.json"].(map[string]any)
	property["contentSchema"] = map[string]any{"$defs": definitions, "$ref": "#/$defs/level30"}
	status, body, _ := protocolRequest(t, f.client(t), http.MethodPost, f.standalone.URL+"/v1/operations", refused, map[string]string{"Authorization": "Bearer " + f.managerToken})
	require.Equal(t, http.StatusBadRequest, status, "references and combinators are outside contentSchemaKeywords: %s", body)

	described := refused
	described["requestId"] = "service-account-key"
	property["contentSchema"] = map[string]any{
		"type": "object", "required": []string{"type", "private_key", "client_email"},
		"properties": map[string]any{"type": map[string]any{"const": "service_account"}, "private_key": map[string]any{"type": "string", "pattern": "^" + pemPrivateKey}},
	}
	status, body, _ = protocolRequest(t, f.client(t), http.MethodPost, f.standalone.URL+"/v1/operations", described, map[string]string{"Authorization": "Bearer " + f.managerToken})
	require.Equal(t, http.StatusCreated, status, string(body))
	var opened Status
	require.NoError(t, json.Unmarshal(body, &opened))
	sentinel := "synthetic-SENTINEL-content-schema"
	_, err = f.saveAs(t, "alice", opened.ID, file(`{"type":"authorized_user","client_email":"a@example.test","private_key":"`+sentinel+`"}`))
	require.ErrorIs(t, err, errContentMismatch)
	require.NotContains(t, err.Error(), sentinel)
	saved, err = f.saveAs(t, "alice", opened.ID, file(`{"type":"service_account","client_email":"a@example.test","private_key":"`+pemPrivateKey+`synthetic"}`))
	require.NoError(t, err)
	require.Equal(t, complete, phase(saved.Conditions))
}
