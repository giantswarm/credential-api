package credential

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apiserver/pkg/authorization/authorizer"
)

// OwnerLabels name the Namespace labels that carry the namespace's owner and the owner's UID.
type OwnerLabels struct {
	Name string `json:"name"`
	UID  string `json:"uid"`
}

// ListingAccess is the access a person's SelfSubjectAccessReview must allow in a namespace to see
// its credentials. UnownedVerb, when set, is also required in a namespace without an owner.
type ListingAccess struct {
	Group       string `json:"group"`
	Resource    string `json:"resource"`
	Verb        string `json:"verb"`
	UnownedVerb string `json:"unownedVerb"`
}

// withDeprecatedDefaults derives the served namespaces from the deprecated tenancy and
// platformNamespace when namespaceSelector is unset: without tenancy only the platform namespace,
// with tenancy every namespace carrying agent-platform's organization label, owned by that
// organization. Owner labels and listing access that are set are kept.
func withDeprecatedDefaults(configuration Config) Config {
	if configuration.NamespaceSelector != nil {
		return configuration
	}
	if configuration.ListingAccess == (ListingAccess{}) {
		configuration.ListingAccess = ListingAccess{Group: "muster.giantswarm.io", Resource: "mcpservers", Verb: "list"}
		if configuration.Tenancy {
			configuration.ListingAccess.UnownedVerb = "update"
		}
	}
	if !configuration.Tenancy {
		if configuration.PlatformNamespace != "" {
			configuration.NamespaceSelector = &metav1.LabelSelector{MatchLabels: map[string]string{corev1.LabelMetadataName: configuration.PlatformNamespace}}
		}
		return configuration
	}
	const organization = "agent-platform.giantswarm.io/organization"
	configuration.NamespaceSelector = &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: organization, Operator: metav1.LabelSelectorOpExists}}}
	if configuration.OwnerLabels == (OwnerLabels{}) {
		configuration.OwnerLabels = OwnerLabels{Name: organization, UID: organization + "-uid"}
	}
	return configuration
}

// servedNamespaces decides which namespaces credential-api serves, who owns them and who sees
// their listing.
type servedNamespaces struct {
	selector labels.Selector
	owner    OwnerLabels
	access   ListingAccess
}

// newServedNamespaces refuses a selector that is invalid or selects every namespace, partial
// owner labels and a listing access without verb or resource.
func newServedNamespaces(configuration Config) (*servedNamespaces, error) {
	configuration = withDeprecatedDefaults(configuration)
	if configuration.NamespaceSelector == nil {
		return nil, errMalformedRequest
	}
	selector, err := metav1.LabelSelectorAsSelector(configuration.NamespaceSelector)
	if err != nil || selector.Empty() {
		return nil, errMalformedRequest
	}
	owner := configuration.OwnerLabels
	if owner != (OwnerLabels{}) && (len(validation.IsQualifiedName(owner.Name)) > 0 || len(validation.IsQualifiedName(owner.UID)) > 0) {
		return nil, errMalformedRequest
	}
	if configuration.ListingAccess.Verb == "" || configuration.ListingAccess.Resource == "" {
		return nil, errMalformedRequest
	}
	return &servedNamespaces{selector: selector, owner: owner, access: configuration.ListingAccess}, nil
}

// serves reports whether credential-api serves namespace.
func (n *servedNamespaces) serves(namespace *corev1.Namespace) bool {
	return namespace.DeletionTimestamp == nil && n.selector.Matches(labels.Set(namespace.Labels))
}

// ownerOf returns the namespace's owner and the owner's UID, empty for a namespace without one.
func (n *servedNamespaces) ownerOf(namespace *corev1.Namespace) (string, string) {
	if n.owner.Name == "" || namespace.Labels[n.owner.Name] == "" {
		return "", ""
	}
	return namespace.Labels[n.owner.Name], namespace.Labels[n.owner.UID]
}

// ownerUID returns the UID of the owner a creation naming owner binds to: a served namespace
// with an owner needs that owner and its UID, one without an owner takes no owner.
func (n *servedNamespaces) ownerUID(namespace *corev1.Namespace, owner string) (string, error) {
	if !n.serves(namespace) {
		return "", refused(errNamespaceNotServed, "namespace not selected")
	}
	name, uid := n.ownerOf(namespace)
	switch {
	case name == "" && owner != "":
		return "", refused(errNamespaceNotServed, "namespace has no owner")
	case name != owner:
		return "", refused(errNamespaceNotServed, "namespace has another owner")
	case name != "" && uid == "":
		return "", refused(errNamespaceNotServed, "namespace owner has no UID")
	}
	return uid, nil
}

func (n *servedNamespaces) listingAccess() authorizer.AttributesRecord {
	return authorizer.AttributesRecord{Verb: n.access.Verb, APIGroup: n.access.Group, Resource: n.access.Resource, ResourceRequest: true}
}

// unownedListingAccess is the second review a namespace without an owner needs, if any.
func (n *servedNamespaces) unownedListingAccess() (authorizer.AttributesRecord, bool) {
	access := n.listingAccess()
	access.Verb = n.access.UnownedVerb
	return access, access.Verb != ""
}
