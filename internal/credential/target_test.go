package credential

import (
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
)

const (
	testOwnerLabel    = "owners.example.test/name"
	testOwnerUIDLabel = "owners.example.test/uid"
	testServedLabel   = "served.example.test/credentials"
)

var testListingAccess = ListingAccess{Group: "example.test", Resource: "widgets", Verb: "list", UnownedVerb: "update"}

func testNamespace(name, uid string, labels map[string]string) *corev1.Namespace {
	if labels == nil {
		labels = map[string]string{}
	}
	labels[corev1.LabelMetadataName] = name
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID(uid), Labels: labels}}
}

func TestTargetServesSelectedNamespacesForTheirOwner(t *testing.T) {
	client := fake.NewClientset(
		testNamespace("owned", "owned-uid", map[string]string{testServedLabel: "true", testOwnerLabel: "example", testOwnerUIDLabel: "owner-uid"}),
		testNamespace("owned-without-uid", "owned-without-uid", map[string]string{testServedLabel: "true", testOwnerLabel: "example"}),
		testNamespace("unowned", "unowned-uid", map[string]string{testServedLabel: "true"}),
		testNamespace("other", "other-uid", map[string]string{testOwnerLabel: "example", testOwnerUIDLabel: "owner-uid"}),
	)
	selected := Config{
		NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{testServedLabel: "true"}},
		OwnerLabels:       OwnerLabels{Name: testOwnerLabel, UID: testOwnerUIDLabel},
		ListingAccess:     testListingAccess,
	}
	withoutOwners := selected
	withoutOwners.OwnerLabels = OwnerLabels{}
	for _, test := range []struct {
		name                    string
		configuration           Config
		organization, namespace string
		want                    string
		refused                 error
	}{
		{name: "a selected namespace with its owner", configuration: selected, organization: "example", namespace: "owned", want: "owned-uid:owner-uid"},
		{name: "a selected namespace with another owner", configuration: selected, organization: "other", namespace: "owned", refused: errNamespaceNotServed},
		{name: "a selected namespace without its owner", configuration: selected, namespace: "owned", refused: errNamespaceNotServed},
		{name: "a selected owner without a UID", configuration: selected, organization: "example", namespace: "owned-without-uid", refused: errNamespaceNotServed},
		{name: "a selected namespace without an owner", configuration: selected, namespace: "unowned", want: "unowned-uid:"},
		{name: "a selected namespace without an owner, named with one", configuration: selected, organization: "example", namespace: "unowned", refused: errNamespaceNotServed},
		{name: "a namespace the selector does not select", configuration: selected, organization: "example", namespace: "other", refused: errNamespaceNotServed},
		{name: "owner labels unset ignore the namespace's labels", configuration: withoutOwners, namespace: "owned", want: "owned-uid:"},
		{name: "owner labels unset refuse an owner", configuration: withoutOwners, organization: "example", namespace: "owned", refused: errNamespaceNotServed},
		{name: "a missing namespace", configuration: selected, namespace: "gone", refused: errOperationGone},
	} {
		t.Run(test.name, func(t *testing.T) {
			namespaces, err := newServedNamespaces(test.configuration)
			require.NoError(t, err)
			service := &Service{admin: client, namespaces: namespaces}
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

func TestTargetDerivesTheDeprecatedTenancy(t *testing.T) {
	organization := map[string]string{"agent-platform.giantswarm.io/organization": "example", "agent-platform.giantswarm.io/organization-uid": "organization-uid"}
	client := fake.NewClientset(
		testNamespace("org-example", "tenant-uid", organization),
		testNamespace("kagent", "kagent-uid", nil),
		testNamespace("public-agents", "public-uid", map[string]string{"agent-platform.giantswarm.io/agents": "true"}),
	)
	for _, test := range []struct {
		name                    string
		tenancy                 bool
		organization, namespace string
		want                    string
		refused                 error
	}{
		{name: "an organization namespace with its organization", tenancy: true, organization: "example", namespace: "org-example", want: "tenant-uid:organization-uid"},
		{name: "another organization's name", tenancy: true, organization: "other", namespace: "org-example", refused: errNamespaceNotServed},
		{name: "an organization namespace without its organization", tenancy: true, namespace: "org-example", refused: errNamespaceNotServed},
		{name: "a namespace without an organization", tenancy: true, namespace: "public-agents", refused: errNamespaceNotServed},
		{name: "the platform namespace with tenancy", tenancy: true, namespace: "kagent", refused: errNamespaceNotServed},
		{name: "the platform namespace without tenancy", namespace: "kagent", want: "kagent-uid:"},
		{name: "another namespace without tenancy", namespace: "public-agents", refused: errNamespaceNotServed},
		{name: "an organization without tenancy", organization: "example", namespace: "kagent", refused: errNamespaceNotServed},
	} {
		t.Run(test.name, func(t *testing.T) {
			namespaces, err := newServedNamespaces(Config{Tenancy: test.tenancy, PlatformNamespace: "kagent"})
			require.NoError(t, err)
			service := &Service{admin: client, namespaces: namespaces}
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

func TestDeprecatedDefaultsKeepTodaysListingAccess(t *testing.T) {
	tenancy, err := newServedNamespaces(Config{Tenancy: true})
	require.NoError(t, err)
	require.Equal(t, ListingAccess{Group: "muster.giantswarm.io", Resource: "mcpservers", Verb: "list", UnownedVerb: "update"}, tenancy.access)
	platform, err := newServedNamespaces(Config{PlatformNamespace: "kagent"})
	require.NoError(t, err)
	require.Equal(t, ListingAccess{Group: "muster.giantswarm.io", Resource: "mcpservers", Verb: "list"}, platform.access)
	require.Equal(t, OwnerLabels{}, platform.owner)
	selected, err := newServedNamespaces(Config{Tenancy: true, NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{testServedLabel: "true"}}, ListingAccess: testListingAccess})
	require.NoError(t, err)
	require.Equal(t, OwnerLabels{}, selected.owner, "a selector ignores the deprecated tenancy")
	require.Equal(t, testListingAccess, selected.access)
}

func TestServedNamespacesRefuseAnInvalidConfiguration(t *testing.T) {
	selector := &metav1.LabelSelector{MatchLabels: map[string]string{testServedLabel: "true"}}
	for name, configuration := range map[string]Config{
		"no selector and no platform namespace without tenancy": {},
		"an invalid selector operator":                          {NamespaceSelector: &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: testServedLabel, Operator: "Matches"}}}, ListingAccess: testListingAccess},
		"an invalid selector key":                               {NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"not a key": "true"}}, ListingAccess: testListingAccess},
		"a selector that selects every namespace":               {NamespaceSelector: &metav1.LabelSelector{}, ListingAccess: testListingAccess},
		"an owner label without its UID label":                  {NamespaceSelector: selector, OwnerLabels: OwnerLabels{Name: testOwnerLabel}, ListingAccess: testListingAccess},
		"a selector without listing access":                     {NamespaceSelector: selector},
		"a listing access without resource":                     {NamespaceSelector: selector, ListingAccess: ListingAccess{Verb: "list"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := newServedNamespaces(configuration)
			require.ErrorIs(t, err, errMalformedRequest)
		})
	}
}
