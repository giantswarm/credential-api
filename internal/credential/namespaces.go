package credential

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// servedNamespaces decides, by the Namespace's labels, where credential-api opens operations and
// lists credentials.
type servedNamespaces struct {
	selector labels.Selector
}

// newServedNamespaces refuses a selector that is missing, invalid or selects every namespace.
func newServedNamespaces(selector *metav1.LabelSelector) (*servedNamespaces, error) {
	if selector == nil {
		return nil, errMalformedRequest
	}
	parsed, err := metav1.LabelSelectorAsSelector(selector)
	if err != nil || parsed.Empty() {
		return nil, errMalformedRequest
	}
	return &servedNamespaces{selector: parsed}, nil
}

// serves reports whether credential-api serves namespace.
func (n *servedNamespaces) serves(namespace *corev1.Namespace) bool {
	return namespace.DeletionTimestamp == nil && n.selector.Matches(labels.Set(namespace.Labels))
}
