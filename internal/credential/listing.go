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

	"github.com/giantswarm/credential-api/destinations"
)

var (
	errListingDenied      = errors.New("your sign-in may not see this organization's credentials; ask an admin of the organization")
	errNamespaceNotListed = errors.New("credentials are not listed in this namespace")
)

// Organization membership is represented by permission to list MCPServers. An Agent namespace without an
// organization, which every person may list, is listed only to whoever may update its MCPServers.
var (
	listingAccess       = authorizer.AttributesRecord{Verb: "list", APIGroup: "muster.giantswarm.io", Resource: "mcpservers", ResourceRequest: true}
	publicListingAccess = authorizer.AttributesRecord{Verb: "update", APIGroup: "muster.giantswarm.io", Resource: "mcpservers", ResourceRequest: true}
)

type CredentialEntry struct {
	Secret       string     `json:"secret" doc:"Secret name registered in credential-destinations; the Secret's existence is not checked."`
	Destinations []string   `json:"destinations" doc:"Destinations allowed by the namespace's credential-destinations entry, not OAuth resource indicators or token audiences."`
	Consumers    []Consumer `json:"consumers" doc:"Current MCPServer, EgressPolicy and ModelConfig objects referencing the credential, with destinations derived from their specs."`
}

type CredentialListing struct {
	Namespace string            `json:"namespace" doc:"The organization namespace."`
	Entries   []CredentialEntry `json:"entries" doc:"Registered credential entries, sorted by Secret name. No values are returned."`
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
	public, err := s.validateListingNamespace(ctx, namespace)
	if err != nil {
		return nil, err
	}
	if public {
		if err := review(ctx, caller.Authorizer(), publicListingAccess, namespace); err != nil {
			return nil, err
		}
	}
	list, err := s.admin.CoreV1().ConfigMaps(namespace).Get(ctx, destinations.ConfigMapName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		list = nil
	} else if err != nil {
		return nil, refused(errDependencyUnavailable, "destination list read: "+statusReason(err))
	}
	consumers, err := s.lists.listConsumers(ctx, namespace)
	if err != nil {
		return nil, err
	}
	found := map[string]*CredentialEntry{}
	if list != nil {
		for name := range list.Data {
			found[name] = &CredentialEntry{Secret: name, Destinations: destinations.List(list.Data).Entry(name)}
		}
	}
	for index := range consumers {
		consumer := &consumers[index]
		sent := map[string][]string{}
		for _, reference := range destinations.References(consumer.Object) {
			if _, ok := found[reference.Secret]; ok {
				sent[reference.Secret] = append(sent[reference.Secret], reference.Destination)
			}
		}
		for secret, targets := range sent {
			slices.Sort(targets)
			credential := found[secret]
			credential.Consumers = append(credential.Consumers, Consumer{Kind: consumer.GetKind(), Name: consumer.GetName(), Destinations: slices.Compact(targets)})
		}
	}
	result := &CredentialListing{Namespace: namespace, Entries: []CredentialEntry{}}
	for _, credential := range found {
		if credential.Destinations == nil {
			credential.Destinations = []string{}
		}
		slices.SortFunc(credential.Consumers, func(a, b Consumer) int {
			return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name))
		})
		if credential.Consumers == nil {
			credential.Consumers = []Consumer{}
		}
		result.Entries = append(result.Entries, *credential)
	}
	slices.SortFunc(result.Entries, func(a, b CredentialEntry) int { return cmp.Compare(a.Secret, b.Secret) })
	return result, nil
}

// validateListingNamespace refuses a namespace whose credentials are not listed, and reports whether it is an Agent
// namespace without an organization.
func (s *Service) validateListingNamespace(ctx context.Context, name string) (bool, error) {
	namespace, err := s.admin.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return false, errNamespaceNotListed
	}
	if err != nil {
		return false, refused(errDependencyUnavailable, "namespace read: "+statusReason(err))
	}
	if namespace.DeletionTimestamp != nil {
		return false, errNamespaceNotListed
	}
	if !s.configuration.Tenancy {
		if name != s.configuration.PlatformNamespace {
			return false, errNamespaceNotListed
		}
		return false, nil
	}
	if namespace.Labels[organizationLabel] != "" {
		return false, nil
	}
	if namespace.Labels[agentNamespaceLabel] != "true" {
		return false, errNamespaceNotListed
	}
	return true, nil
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
	return refused(errListingDenied, "access review denied "+access.Verb+" on mcpservers")
}
