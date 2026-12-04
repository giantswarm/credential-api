package credential

import (
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
)

func TestTargetServesOrganizationsAndThePlatformNamespace(t *testing.T) {
	organizationLabels := map[string]string{"agent-platform.giantswarm.io/organization": "example", "agent-platform.giantswarm.io/organization-uid": "organization-uid"}
	client := fake.NewClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "agents-example", UID: types.UID("tenant-uid"), Labels: organizationLabels}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "public-agents", UID: types.UID("platform-uid")}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "other"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "labelled-platform", Labels: organizationLabels}},
	)
	for _, test := range []struct {
		name                    string
		tenancy                 bool
		platformNamespace       string
		organization, namespace string
		want                    string
		refused                 error
	}{
		{name: "an organization namespace with its organization", tenancy: true, platformNamespace: "public-agents", organization: "example", namespace: "agents-example", want: "tenant-uid:organization-uid"},
		{name: "the platform namespace without an organization, with tenancy", tenancy: true, platformNamespace: "public-agents", namespace: "public-agents", want: "platform-uid:"},
		{name: "the platform namespace without tenancy", platformNamespace: "public-agents", namespace: "public-agents", want: "platform-uid:"},
		{name: "another namespace without an organization", tenancy: true, platformNamespace: "public-agents", namespace: "other", refused: errMalformedRequest},
		{name: "the platform namespace with an organization", tenancy: true, platformNamespace: "public-agents", organization: "example", namespace: "public-agents", refused: errMalformedRequest},
		{name: "an organization namespace as the platform namespace", tenancy: true, platformNamespace: "labelled-platform", namespace: "labelled-platform", refused: errMalformedRequest},
		{name: "another organization's name", tenancy: true, platformNamespace: "public-agents", organization: "other", namespace: "agents-example", refused: errMalformedRequest},
		{name: "no platform namespace configured", tenancy: true, namespace: "public-agents", refused: errMalformedRequest},
		{name: "an organization without tenancy", platformNamespace: "public-agents", organization: "example", namespace: "agents-example", refused: errMalformedRequest},
		{name: "a missing namespace", tenancy: true, platformNamespace: "gone", namespace: "gone", refused: errOperationGone},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := &Service{admin: client, configuration: Config{Tenancy: test.tenancy, PlatformNamespace: test.platformNamespace}}
			got, err := service.target(t.Context(), Create{Organization: test.organization, Namespace: test.namespace})
			if test.refused != nil {
				require.ErrorIs(t, err, test.refused)
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.want, got)
		})
	}
}
