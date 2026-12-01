package credential

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestBoundConsumerProtocol(t *testing.T) {
	fixture := protocolSetup(t)
	logged := auditLog(t)
	_, err := fixture.admin.RbacV1().Roles("tenant").Create(t.Context(), &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: "consumer-reader"},
		Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"get"}}},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = fixture.admin.RbacV1().RoleBindings("tenant").Create(t.Context(), &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "consumer-reader"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "consumer-reader"},
		Subjects:   []rbacv1.Subject{{Kind: "User", Name: "oidc:admin", APIGroup: rbacv1.GroupName}},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	consumer, err := fixture.admin.CoreV1().ConfigMaps("tenant").Create(t.Context(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "consumer"}}, metav1.CreateOptions{})
	require.NoError(t, err)
	creation := fixture.request("bound", "admin")
	creation.Consumers = []Consumer{{APIVersion: "v1", Kind: "ConfigMap", Name: consumer.Name, UID: string(consumer.UID), Destinations: []string{"https://provider.example.test/v1"}}}
	operation := fixture.open(t, creation)
	token := fixture.idp.token(t, "admin", "")
	var confirmation *Confirmation
	require.Eventually(t, func() bool {
		confirmation, err = fixture.service.Confirm(t.Context(), creation.Person, token, operation.ID)
		return err == nil
	}, 10*time.Second, 100*time.Millisecond)
	values := Save{Version: confirmation.Version, Confirmation: confirmation.Confirmation, Values: map[string]json.RawMessage{
		"client_id": json.RawMessage(`"client"`), "client_secret": json.RawMessage(`"fixture"`), "file": json.RawMessage(`"file"`),
	}}
	_, err = fixture.service.Save(t.Context(), creation.Person, token, operation.ID, values)
	require.NoError(t, err)
	secret, err := fixture.admin.CoreV1().Secrets("tenant").Get(t.Context(), creation.Secret, metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, consumer.UID, secret.OwnerReferences[0].UID)
	require.Contains(t, secret.Annotations[consumersAnnotation], creation.Consumers[0].UID)
	require.NotEmpty(t, logged(operation.ID, complete))

	t.Run("recreation after confirmation refuses the save", func(t *testing.T) {
		creation.RequestID, creation.Secret = "recreated", "tenant-credential-model-recreated"
		operation := fixture.open(t, creation)
		confirmation, err := fixture.service.Confirm(t.Context(), creation.Person, token, operation.ID)
		require.NoError(t, err)
		require.NoError(t, fixture.admin.CoreV1().ConfigMaps("tenant").Delete(t.Context(), consumer.Name, metav1.DeleteOptions{}))
		_, err = fixture.admin.CoreV1().ConfigMaps("tenant").Create(t.Context(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: consumer.Name}}, metav1.CreateOptions{})
		require.NoError(t, err)
		values.Version, values.Confirmation = confirmation.Version, confirmation.Confirmation
		_, err = fixture.service.Save(t.Context(), creation.Person, token, operation.ID, values)
		require.ErrorIs(t, err, errOperationChanged)
		_, err = fixture.admin.CoreV1().Secrets("tenant").Get(t.Context(), creation.Secret, metav1.GetOptions{})
		require.True(t, apierrors.IsNotFound(err))
		refusals := logged(operation.ID, "refused")
		require.NotEmpty(t, refusals)
		require.Equal(t, "consumer identity changed", refusals[len(refusals)-1]["reason"])
	})
	t.Run("the person must be allowed to read consumer metadata", func(t *testing.T) {
		creation := fixture.request("no-consumer-access", "alice")
		creation.Consumers = []Consumer{{APIVersion: "v1", Kind: "ConfigMap", Name: consumer.Name, UID: string(consumer.UID), Destinations: []string{"https://provider.example.test/v1"}}}
		operation := fixture.open(t, creation)
		_, err := fixture.service.Confirm(t.Context(), creation.Person, fixture.idp.token(t, "alice", ""), operation.ID)
		require.ErrorIs(t, err, errConsumerUnverified)
		status, detail := problem(err)
		require.Equal(t, 403, status)
		require.Contains(t, detail, "consumer identity")
		require.NotContains(t, detail, "write this Secret")
		require.Equal(t, "The consumer could not be checked", noticeFor(err).Title)
	})
	fixture.requestsMu.Lock()
	defer fixture.requestsMu.Unlock()
	for _, request := range fixture.requests {
		require.False(t, strings.HasPrefix(request, "GET /api/v1/namespaces/tenant/secrets/"), "the service must never read a credential value")
	}
}
