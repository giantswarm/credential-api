package credential

import (
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
)

func TestTargetServesOrganizationsAndAgentNamespaces(t *testing.T) {
	organization := map[string]string{organizationLabel: "example", "agent-platform.giantswarm.io/organization-uid": "organization-uid"}
	labelled := map[string]string{organizationLabel: "example", "agent-platform.giantswarm.io/organization-uid": "organization-uid", agentNamespaceLabel: "true"}
	client := fake.NewClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "agents-example", UID: types.UID("tenant-uid"), Labels: organization}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "public-agents-example", UID: types.UID("public-tenant-uid"), Labels: labelled}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "public-agents", UID: types.UID("public-uid"), Labels: map[string]string{agentNamespaceLabel: "true"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kagent", UID: types.UID("kagent-uid")}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "unlabelled-value", Labels: map[string]string{agentNamespaceLabel: "yes"}}},
	)
	for _, test := range []struct {
		name                    string
		tenancy                 bool
		organization, namespace string
		want                    string
		refused                 error
	}{
		{name: "an organization namespace with its organization", tenancy: true, organization: "example", namespace: "agents-example", want: "tenant-uid:organization-uid"},
		{name: "an organization's public namespace with its organization", tenancy: true, organization: "example", namespace: "public-agents-example", want: "public-tenant-uid:organization-uid"},
		{name: "the Platform public namespace without an organization", tenancy: true, namespace: "public-agents", want: "public-uid:"},
		{name: "the Platform public namespace with an organization", tenancy: true, organization: "example", namespace: "public-agents", refused: errMalformedRequest},
		{name: "an organization namespace without its organization", tenancy: true, namespace: "agents-example", refused: errMalformedRequest},
		{name: "another organization's name", tenancy: true, organization: "other", namespace: "agents-example", refused: errMalformedRequest},
		{name: "a namespace that is no Agent namespace", tenancy: true, namespace: "kagent", refused: errMalformedRequest},
		{name: "an Agent namespace label with another value", tenancy: true, namespace: "unlabelled-value", refused: errMalformedRequest},
		{name: "the platform namespace without tenancy", namespace: "kagent", want: "kagent-uid:"},
		{name: "another namespace without tenancy", namespace: "public-agents", refused: errMalformedRequest},
		{name: "an organization without tenancy", organization: "example", namespace: "kagent", refused: errMalformedRequest},
		{name: "a missing namespace", tenancy: true, namespace: "gone", refused: errOperationGone},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := &Service{admin: client, configuration: Config{Tenancy: test.tenancy, PlatformNamespace: "kagent"}}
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
