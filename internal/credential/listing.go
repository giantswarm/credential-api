package credential

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apiserver/pkg/authorization/authorizer"
)

const (
	// credentialGroup is the API group of the virtual resources RBAC authorizes credential-api's
	// callers on: managers create operations, people list credentials. Neither is served.
	credentialGroup   = "credential.giantswarm.io" // #nosec G101 -- An API group, not a credential.
	credentialVersion = "v1"
)

var (
	errListingDenied      = errors.New("your sign-in may not see this namespace's credentials; ask an admin of the namespace")
	errNamespaceNotListed = errors.New("credentials are not listed in this namespace")
	// listingAccess is what a person's SelfSubjectAccessReview must allow in a namespace to see its
	// credentials.
	listingAccess = authorizer.AttributesRecord{Verb: "list", APIGroup: credentialGroup, APIVersion: credentialVersion, Resource: "credentials", ResourceRequest: true}
)

type CredentialEntry struct {
	Secret       string   `json:"secret" doc:"Secret name registered in the namespace's destination list; the Secret's existence is not checked."`
	Destinations []string `json:"destinations" doc:"Destinations the entry allows, as stored, not OAuth resource indicators or token audiences."`
}

type CredentialListing struct {
	Namespace string            `json:"namespace" doc:"The namespace."`
	Entries   []CredentialEntry `json:"entries" doc:"The destination list's entries, sorted by Secret name. No values are returned."`
}

func (s *Service) ListCredentials(ctx context.Context, person Person, token, namespace string) (*CredentialListing, error) {
	listing, err := s.listCredentials(ctx, token, namespace)
	event := audit{At: time.Now(), Person: person, Namespace: namespace, Outcome: outcomeListed, Step: stepList}
	if err != nil {
		event.Outcome = outcomeRefused
		logAudit(event, reasonOf(err))
		return nil, err
	}
	logAudit(event, "")
	return listing, nil
}

func (s *Service) listCredentials(ctx context.Context, token, namespace string) (*CredentialListing, error) {
	if len(validation.IsDNS1123Label(namespace)) > 0 {
		return nil, errMalformedRequest
	}
	caller, err := s.users.ForToken(token)
	if err != nil {
		return nil, refused(errTokenRejected, "no Kubernetes client for the person's token")
	}
	if err := review(ctx, caller.Authorizer(), listingAccess, namespace); err != nil {
		return nil, err
	}
	if err := s.validateListingNamespace(ctx, namespace); err != nil {
		return nil, err
	}
	list, err := s.admin.CoreV1().ConfigMaps(namespace).Get(ctx, s.lists.name, metav1.GetOptions{})
	result := &CredentialListing{Namespace: namespace, Entries: []CredentialEntry{}}
	if apierrors.IsNotFound(err) {
		return result, nil
	}
	if err != nil {
		return nil, refused(errDependencyUnavailable, "destination list read: "+statusReason(err))
	}
	for name, entry := range list.Data {
		destinations := parseEntry(entry)
		if destinations == nil {
			destinations = []string{}
		}
		result.Entries = append(result.Entries, CredentialEntry{Secret: name, Destinations: destinations})
	}
	slices.SortFunc(result.Entries, func(a, b CredentialEntry) int { return cmp.Compare(a.Secret, b.Secret) })
	return result, nil
}

// validateListingNamespace refuses a namespace credential-api does not serve.
func (s *Service) validateListingNamespace(ctx context.Context, name string) error {
	namespace, err := s.admin.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return errNamespaceNotListed
	}
	if err != nil {
		return refused(errDependencyUnavailable, "namespace read: "+statusReason(err))
	}
	if !s.namespaces.serves(namespace) {
		return errNamespaceNotListed
	}
	return nil
}

// review asks the API server whether the person may do access in namespace.
func review(ctx context.Context, authorize authorizer.Authorizer, access authorizer.AttributesRecord, namespace string) error {
	access.Namespace = namespace
	decision, _, err := authorize.Authorize(ctx, access)
	switch {
	case decision == authorizer.DecisionAllow:
		return nil
	case apierrors.IsUnauthorized(err):
		return refused(errTokenRejected, "access review: "+statusReason(err))
	case err != nil:
		return refused(errDependencyUnavailable, "access review failed: "+statusReason(err))
	}
	return refused(errListingDenied, "access review denied "+access.Verb+" on "+access.Resource)
}
