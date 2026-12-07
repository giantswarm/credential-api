package credential

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
)

const testServedLabel = "served.example.test/credentials"

var testSelector = &metav1.LabelSelector{MatchLabels: map[string]string{testServedLabel: "true"}}

func testNamespace(name, uid string, labels map[string]string) *corev1.Namespace {
	if labels == nil {
		labels = map[string]string{}
	}
	labels[corev1.LabelMetadataName] = name
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID(uid), Labels: labels}}
}

func TestTargetDistinguishesUnavailableNamespacesFromMissingOnes(t *testing.T) {
	client := fake.NewClientset()
	client.PrependReactor("get", "namespaces", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewServiceUnavailable("namespace read unavailable")
	})
	service := &Service{admin: client}
	_, err := service.target(t.Context(), "tenant")
	require.ErrorIs(t, err, errDependencyUnavailable)
	require.NotErrorIs(t, err, errNamespaceNotServed)
}

func TestTargetBindsASelectedNamespaceByItsUID(t *testing.T) {
	terminating := testNamespace("terminating", "terminating-uid", map[string]string{testServedLabel: "true"})
	terminating.DeletionTimestamp = &metav1.Time{Time: time.Now()}
	terminating.Finalizers = []string{"kubernetes"}
	client := fake.NewClientset(
		testNamespace("selected", "selected-uid", map[string]string{testServedLabel: "true"}),
		testNamespace("other", "other-uid", map[string]string{testServedLabel: "false"}),
		terminating,
	)
	namespaces, err := newServedNamespaces(testSelector)
	require.NoError(t, err)
	service := &Service{admin: client, namespaces: namespaces}
	for _, test := range []struct {
		namespace, want string
		refused         error
	}{
		{namespace: "selected", want: "selected-uid"},
		{namespace: "other", refused: errNamespaceNotServed},
		{namespace: "terminating", refused: errNamespaceNotServed},
		{namespace: "gone", refused: errNamespaceNotServed},
	} {
		t.Run(test.namespace, func(t *testing.T) {
			got, err := service.target(t.Context(), test.namespace)
			if test.refused != nil {
				require.ErrorIs(t, err, test.refused)
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.want, got)
		})
	}
}

func TestServedNamespacesRefuseAnInvalidSelector(t *testing.T) {
	for name, selector := range map[string]*metav1.LabelSelector{
		"no selector":                             nil,
		"an invalid selector operator":            {MatchExpressions: []metav1.LabelSelectorRequirement{{Key: testServedLabel, Operator: "Matches"}}},
		"an invalid selector key":                 {MatchLabels: map[string]string{"not a key": "true"}},
		"a selector that selects every namespace": {},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := newServedNamespaces(selector)
			require.ErrorIs(t, err, errMalformedRequest)
		})
	}
	byName, err := newServedNamespaces(&metav1.LabelSelector{MatchLabels: map[string]string{corev1.LabelMetadataName: "platform"}})
	require.NoError(t, err)
	require.True(t, byName.serves(testNamespace("platform", "uid", nil)))
	require.False(t, byName.serves(testNamespace("other", "uid", nil)))
}
