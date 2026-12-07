package credential

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/giantswarm/credential-api/destinations"
)

func TestBrowserAccessReviewPreservesTheManagersVerifiedIdentity(t *testing.T) {
	manager := Manager{Username: managerIdentity, UID: "manager-uid", Groups: testManagerUser.Groups, Extra: map[string]authorizationv1.ExtraValue{"authentication.kubernetes.io/pod-name": {"models"}}}
	client := fake.NewClientset(testNamespace("tenant", "namespace-uid", map[string]string{testServedLabel: "true"}), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: destinations.ConfigMapName, Namespace: "tenant"}})
	namespaces, err := newServedNamespaces(testSelector)
	require.NoError(t, err)
	service := &Service{admin: client, namespaces: namespaces, configuration: Config{IdentifierKey: []byte(strings.Repeat("k", 32))}, store: &Store{maps: client.CoreV1().ConfigMaps("credentials"), capacity: 8}}
	service.lists = &lists{service: service}
	var reviews int
	client.PrependReactor("create", "subjectaccessreviews", func(action clienttesting.Action) (bool, runtime.Object, error) {
		reviews++
		spec := action.(clienttesting.CreateAction).GetObject().(*authorizationv1.SubjectAccessReview).Spec
		require.Equal(t, manager.Username, spec.User)
		require.Equal(t, manager.UID, spec.UID)
		require.Equal(t, manager.Groups, spec.Groups)
		require.Equal(t, manager.Extra, spec.Extra)
		require.Equal(t, "tenant-credential-model-sonnet", spec.ResourceAttributes.Name, "the request's Secret, also when the browser reads the operation")
		return true, &authorizationv1.SubjectAccessReview{Status: authorizationv1.SubjectAccessReviewStatus{Allowed: true}}, nil
	})
	request := validRequest()
	opened, err := service.Open(t.Context(), manager, request)
	require.NoError(t, err)
	_, err = service.owned(t.Context(), request.Person, opened.ID)
	require.NoError(t, err)
	require.Equal(t, 2, reviews)
}

func TestRecreatedServiceAccountCannotAdoptAnOperation(t *testing.T) {
	client := fake.NewClientset()
	store := &Store{maps: client.CoreV1().ConfigMaps("credentials")}
	service := &Service{store: store}
	operation := &Operation{ID: strings.Repeat("b", 48), Manager: managerIdentity, ManagerUID: "original-uid", State: pending, ExpiresAt: time.Now().Add(lifetime)}
	require.NoError(t, store.put(t.Context(), operation))
	recreated := Manager{Username: operation.Manager, UID: "recreated-uid"}
	_, err := service.managed(t.Context(), recreated, operation.ID)
	require.ErrorIs(t, err, errOperationGone)
	_, err = service.FetchFile(t.Context(), recreated, operation.ID)
	require.ErrorIs(t, err, errOperationGone)
	_, err = service.Withdraw(t.Context(), recreated, operation.ID)
	require.ErrorIs(t, err, errOperationGone)
	require.ErrorIs(t, service.AcknowledgeFile(t.Context(), recreated, operation.ID, nil), errOperationGone)
	retry := *operation
	retry.ManagerUID = recreated.UID
	_, err = store.prepare(t.Context(), &retry)
	require.ErrorIs(t, err, errOperationChanged)
	stored, err := store.read(t.Context(), operation.ID)
	require.NoError(t, err)
	require.Equal(t, operation.ManagerUID, stored.ManagerUID)
	require.Equal(t, pending, stored.State)
}
