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

var (
	errListDenied      = errors.New("your sign-in may not see this organization's credentials; ask an admin of the organization")
	errNotOrganization = errors.New("not an organization namespace")
)

// listingAccess is what a person must be allowed in a namespace to see its credentials: what the
// organization's viewers, editors and admins have.
var listingAccess = authorizer.AttributesRecord{Verb: "list", APIGroup: "muster.giantswarm.io", Resource: "mcpservers", ResourceRequest: true}

type CredentialUser struct {
	Kind        string `json:"kind" enum:"MCPServer,EgressPolicy,ModelConfig" doc:"Kind of the object that uses the credential."`
	Name        string `json:"name" doc:"Name of that object in the namespace."`
	Destination string `json:"destination,omitempty" doc:"Where the object sends the credential, in stored form; empty when its address has no host."`
}

type ListedCredential struct {
	Secret       string           `json:"secret" doc:"Name of the credential's Secret."`
	Destinations []string         `json:"destinations" doc:"Where the credential may be sent: its entry in the namespace's credential-destinations list."`
	Users        []CredentialUser `json:"users" doc:"Every MCPServer, EgressPolicy and ModelConfig of the namespace that names the credential, read now."`
}

type Credentials struct {
	Namespace   string             `json:"namespace" doc:"The organization namespace."`
	Credentials []ListedCredential `json:"credentials" doc:"The namespace's credentials, by Secret name. Never a value."`
}

// Credentials lists a namespace's credentials for a person who may list its MCPServers: every
// credential its destination list holds, and what uses each. It reads no Secret.
func (s *Service) Credentials(ctx context.Context, person Person, token, namespace string) (*Credentials, error) {
	credentials, err := s.credentials(ctx, token, namespace)
	entry := audit{At: time.Now(), Person: person, Namespace: namespace, Outcome: outcomeListed, Step: stepList}
	if err != nil {
		entry.Outcome = outcomeRefused
		logAudit(entry, reasonOf(err))
		return nil, err
	}
	logAudit(entry, "")
	return credentials, nil
}

func (s *Service) credentials(ctx context.Context, token, namespace string) (*Credentials, error) {
	if len(validation.IsDNS1123Label(namespace)) > 0 {
		return nil, errMalformedRequest
	}
	caller, err := s.users.ForToken(token)
	if err != nil {
		return nil, refused(errTokenRejected, "no Kubernetes client for the person's token")
	}
	access := listingAccess
	access.Namespace = namespace
	decision, _, err := caller.Authorizer().Authorize(ctx, access)
	switch {
	case decision == authorizer.DecisionAllow:
	case apierrors.IsUnauthorized(err):
		return nil, refused(errTokenRejected, "access review: "+statusReason(err))
	case err != nil:
		return nil, refused(errDependencyUnavailable, "access review failed: "+statusReason(err))
	default:
		return nil, refused(errListDenied, "access review denied list on mcpservers")
	}
	if err := s.organization(ctx, namespace); err != nil {
		return nil, err
	}
	list, err := s.admin.CoreV1().ConfigMaps(namespace).Get(ctx, destinationList, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		list = nil
	} else if err != nil {
		return nil, refused(errDependencyUnavailable, "destination list read: "+statusReason(err))
	}
	consumers, err := s.lists.consumersOf(ctx, namespace)
	if err != nil {
		return nil, err
	}
	found := map[string]*ListedCredential{}
	if list != nil {
		for name := range list.Data {
			found[name] = &ListedCredential{Secret: name, Destinations: entryOf(list, name)}
		}
	}
	for index := range consumers {
		consumer := &consumers[index]
		for _, use := range usesOf(consumer) {
			if credential, ok := found[use.secret]; ok {
				credential.Users = append(credential.Users, CredentialUser{Kind: consumer.GetKind(), Name: consumer.GetName(), Destination: use.destination})
			}
		}
	}
	result := &Credentials{Namespace: namespace, Credentials: []ListedCredential{}}
	for _, credential := range found {
		if credential.Destinations == nil {
			credential.Destinations = []string{}
		}
		slices.SortFunc(credential.Users, func(a, b CredentialUser) int {
			return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Destination, b.Destination))
		})
		credential.Users = slices.Compact(credential.Users)
		if credential.Users == nil {
			credential.Users = []CredentialUser{}
		}
		result.Credentials = append(result.Credentials, *credential)
	}
	slices.SortFunc(result.Credentials, func(a, b ListedCredential) int { return cmp.Compare(a.Secret, b.Secret) })
	return result, nil
}

// organization refuses a namespace whose credentials credential-api does not list: it lists an
// organization namespace with tenancy, otherwise the platform namespace.
func (s *Service) organization(ctx context.Context, name string) error {
	namespace, err := s.admin.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return errNotOrganization
	}
	if err != nil {
		return refused(errDependencyUnavailable, "namespace read: "+statusReason(err))
	}
	if namespace.DeletionTimestamp != nil {
		return errNotOrganization
	}
	if s.configuration.Tenancy && (namespace.Labels[organizationLabel] == "" || name == s.configuration.PlatformNamespace) {
		return errNotOrganization
	}
	if !s.configuration.Tenancy && name != s.configuration.PlatformNamespace {
		return errNotOrganization
	}
	return nil
}
