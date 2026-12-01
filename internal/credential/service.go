package credential

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/giantswarm/mcp-oauth/providers/oidc"
	sharedk8s "github.com/giantswarm/mcp-toolkit/k8s"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/metadata/metadatainformer"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
)

type Config struct {
	Installation      string              `json:"installation"`
	Origin            string              `json:"origin"`
	Namespace         string              `json:"namespace"`
	Audience          string              `json:"audience"`
	Managers          map[string][]string `json:"managers"`
	Tenancy           bool                `json:"tenancy"`
	PlatformNamespace string              `json:"platformNamespace"`
	Capacity          int64               `json:"capacity"`
	AuditCapacity     int64               `json:"auditCapacity"`
	AuditRetention    time.Duration       `json:"-"`
	IdentifierKey     []byte              `json:"-"`
}

type Service struct {
	configuration Config
	admin         kubernetes.Interface
	users         *sharedk8s.UserClients
	store         *Store
}

func (s *Service) Expire(ctx context.Context, interval time.Duration) { s.store.Expire(ctx, interval) }

// Watch keeps the names of stored operations in memory until ctx ends, so sign-in can refuse an
// unknown operation without an API call.
func (s *Service) Watch(ctx context.Context) { s.store.operations.RunWithContext(ctx) }

// validOrigin accepts only the form a browser sends in its Origin header: lowercase host, no
// default port, nothing after the authority.
func validOrigin(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != httpsScheme || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.Opaque != "" {
		return false
	}
	if strings.ContainsAny(parsed.Host, "{}*\\") || parsed.Host != strings.ToLower(parsed.Host) || parsed.Port() == "443" || strings.HasSuffix(parsed.Host, ":") || parsed.Hostname() == "" {
		return false
	}
	return parsed.String() == raw
}

func validIssuer(raw string) bool {
	parsed, err := url.Parse(raw)
	return err == nil && parsed.Scheme == httpsScheme && parsed.Host != "" && parsed.User == nil && parsed.RawQuery == "" && parsed.Fragment == ""
}

func New(configuration Config, base *rest.Config) (*Service, error) {
	if base == nil || base.Host == "" {
		return nil, errMalformedRequest
	}
	if !validOrigin(configuration.Origin) || configuration.Installation == "" || configuration.Audience == "" || len(validation.IsDNS1123Label(configuration.Namespace)) > 0 || configuration.Capacity < 1 || configuration.Capacity > 256 || (!configuration.Tenancy && configuration.PlatformNamespace == "") || len(configuration.IdentifierKey) < 32 || configuration.AuditCapacity < 1 || configuration.AuditCapacity+configuration.Capacity*(1+retainedPerCapacity)+16 > quotaConfigMaps || configuration.AuditRetention < time.Hour {
		return nil, errMalformedRequest
	}
	owners := map[string]string{}
	for manager, prefixes := range configuration.Managers {
		if !strings.HasPrefix(manager, "system:serviceaccount:") || len(strings.Split(manager, ":")) != 4 || len(prefixes) == 0 {
			return nil, errMalformedRequest
		}
		for _, prefix := range prefixes {
			for existing, owner := range owners {
				if owner != manager && (strings.HasPrefix(existing, prefix) || strings.HasPrefix(prefix, existing)) {
					return nil, errMalformedRequest
				}
			}
			owners[prefix] = manager
			kind := strings.TrimSuffix(strings.TrimPrefix(prefix, "tenant-credential-"), "-")
			if prefix != "tenant-credential-"+kind+"-" || kind == "" || len(validation.IsDNS1123Label(kind)) > 0 {
				return nil, errMalformedRequest
			}
		}
	}
	base = rest.CopyConfig(base)
	base.WarningHandlerWithContext = rest.NoWarnings{}
	if base.Timeout == 0 {
		base.Timeout = 20 * time.Second
	}
	// A save makes about ten API calls; client-go's default of 5 per second would serialize
	// concurrent people behind each other.
	if base.QPS == 0 {
		base.QPS, base.Burst = 50, 100
	}
	admin, err := kubernetes.NewForConfig(base)
	if err != nil {
		return nil, errDependencyUnavailable
	}
	users, err := sharedk8s.NewUserClients(base, nil)
	if err != nil {
		return nil, errDependencyUnavailable
	}
	names, err := metadata.NewForConfig(base)
	if err != nil {
		return nil, errDependencyUnavailable
	}
	operations := metadatainformer.NewFilteredMetadataInformer(names, corev1.SchemeGroupVersion.WithResource("configmaps"), configuration.Namespace, 0, cache.Indexers{}, func(options *metav1.ListOptions) {
		options.LabelSelector = operationLabel + "=" + labelEnabled
	}).Informer()
	if err := operations.SetTransform(func(object any) (any, error) {
		if item, ok := object.(*metav1.PartialObjectMetadata); ok {
			item.ManagedFields, item.Annotations = nil, nil
		}
		return object, nil
	}); err != nil {
		return nil, errDependencyUnavailable
	}
	return &Service{configuration: configuration, admin: admin, users: users, store: &Store{maps: admin.CoreV1().ConfigMaps(configuration.Namespace), namespace: configuration.Namespace, operations: operations, capacity: configuration.Capacity, auditCapacity: configuration.AuditCapacity, auditRetention: configuration.AuditRetention}}, nil
}

func (s *Service) AuthenticateManager(ctx context.Context, token string) (string, error) {
	manager, err := s.authenticateManager(ctx, token)
	if err != nil {
		logAudit(audit{At: time.Now(), Manager: manager, Outcome: "refused-manager"}, reasonOf(err))
		return "", err
	}
	return manager, nil
}

// authenticateManager returns the manager's name as soon as TokenReview establishes it, also
// with a refusal, so the log names who was refused.
func (s *Service) authenticateManager(ctx context.Context, token string) (string, error) {
	if token == "" {
		return "", refused(errManagerRefused, "no bearer token")
	}
	review, err := s.admin.AuthenticationV1().TokenReviews().Create(ctx, &authenticationv1.TokenReview{Spec: authenticationv1.TokenReviewSpec{Token: token, Audiences: []string{s.configuration.Audience}}}, metav1.CreateOptions{})
	if err != nil {
		return "", refused(errManagerRefused, "token review failed: "+statusReason(err))
	}
	if !review.Status.Authenticated || review.Status.Error != "" || !slices.Contains(review.Status.Audiences, s.configuration.Audience) {
		return "", refused(errManagerRefused, "token not authenticated for the audience")
	}
	manager := review.Status.User.Username
	claims, parseErr := oidc.ParseUnverifiedClaims(token)
	issuedAt, issuedOK := claims["iat"].(float64)
	expires, expiresOK := claims["exp"].(float64)
	if parseErr != nil || !issuedOK || !expiresOK || expires-issuedAt > 3600 || expires <= issuedAt {
		return manager, refused(errManagerRefused, "token lifetime above one hour or unreadable")
	}
	if _, ok := s.configuration.Managers[manager]; !ok {
		return manager, refused(errManagerRefused, "not a listed manager")
	}
	extra := make(map[string]authorizationv1.ExtraValue, len(review.Status.User.Extra))
	for key, values := range review.Status.User.Extra {
		extra[key] = authorizationv1.ExtraValue(values)
	}
	accessReview, err := s.admin.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User: review.Status.User.Username, UID: review.Status.User.UID, Groups: review.Status.User.Groups, Extra: extra,
			ResourceAttributes: &authorizationv1.ResourceAttributes{Namespace: s.configuration.Namespace, Verb: "create", Group: "credential.giantswarm.io", Version: "v1", Resource: "operations"},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		return manager, refused(errManagerRefused, "access review failed: "+statusReason(err))
	}
	if accessReview == nil || accessReview.Status.EvaluationError != "" || !accessReview.Status.Allowed || accessReview.Status.Denied {
		return manager, refused(errManagerRefused, "access review denied create on operations")
	}
	return manager, nil
}

func (s *Service) target(ctx context.Context, request Create) (string, error) {
	if !s.configuration.Tenancy {
		if request.Organization != "" || request.Namespace != s.configuration.PlatformNamespace {
			return "", errMalformedRequest
		}
	} else if request.Organization == "" {
		return "", errMalformedRequest
	}
	namespace, err := s.admin.CoreV1().Namespaces().Get(ctx, request.Namespace, metav1.GetOptions{})
	if err != nil || namespace.DeletionTimestamp != nil {
		return "", errOperationGone
	}
	if s.configuration.Tenancy && (namespace.Labels["agent-platform.giantswarm.io/organization"] != request.Organization || namespace.Labels["agent-platform.giantswarm.io/organization-uid"] == "") {
		return "", errMalformedRequest
	}
	return string(namespace.UID) + ":" + namespace.Labels["agent-platform.giantswarm.io/organization-uid"], nil
}

func (s *Service) Open(ctx context.Context, manager string, request Create) (*Status, error) {
	status, err := s.open(ctx, manager, request)
	if err != nil {
		logAudit(audit{At: time.Now(), Person: request.Person, Manager: manager, Namespace: request.Namespace, Name: request.Secret, Mode: request.Mode, Outcome: "refused-manager"}, reasonOf(err))
	}
	return status, err
}

func (s *Service) open(ctx context.Context, manager string, request Create) (*Status, error) {
	prefixes, ok := s.configuration.Managers[manager]
	if !ok {
		return nil, refused(errManagerRefused, "not a listed manager")
	}
	if request.Mode != "apply" {
		return nil, errUnsupportedMode
	}
	if request.RequestID == "" || len(request.RequestID) > 256 || !validIssuer(request.Person.Issuer) || request.Person.Subject == "" || len(request.Person.Subject) > 512 || len(request.Description) > 2048 || len(request.Consumers) == 0 || len(request.Consumers) > 64 || len(validation.IsDNS1123Subdomain(request.Secret)) > 0 || len(validation.IsDNS1123Label(request.Namespace)) > 0 {
		return nil, errMalformedRequest
	}
	if request.Actor != nil && (!validIssuer(request.Actor.Issuer) || request.Actor.Subject == "" || len(request.Actor.Subject) > 512) {
		return nil, errMalformedRequest
	}
	if !slices.ContainsFunc(prefixes, func(prefix string) bool {
		return strings.HasPrefix(request.Secret, prefix) && len(request.Secret) > len(prefix)
	}) {
		return nil, refused(errManagerRefused, "Secret name outside the manager's prefixes")
	}
	if err := validateFields(request.Fields); err != nil {
		return nil, err
	}
	for _, consumer := range request.Consumers {
		if consumer.Kind == "" || len(consumer.Kind) > 128 || consumer.Name == "" || len(consumer.Name) > 253 || len(consumer.Destinations) == 0 || len(consumer.Destinations) > 64 {
			return nil, errMalformedRequest
		}
		for _, destination := range consumer.Destinations {
			parsed, err := url.Parse(destination)
			if err != nil || parsed.Scheme != httpsScheme || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
				return nil, errMalformedRequest
			}
		}
	}
	namespaceUID, err := s.target(ctx, request)
	if err != nil {
		return nil, err
	}
	operation := &Operation{Create: request, ID: identifier(s.configuration.IdentifierKey, manager, request), Manager: manager, NamespaceUID: namespaceUID, ExpiresAt: time.Now().Add(lifetime), State: pending, Confirmation: digest(request)}
	operation, err = s.store.prepare(ctx, operation)
	if err != nil {
		return nil, err
	}
	operationsOpened.Inc()
	return s.status(operation), nil
}

func (s *Service) status(operation *Operation) *Status {
	state := operation.State
	if state == saving && time.Since(operation.SavingSince) > writeBudget {
		state = uncertain
	}
	return &Status{ID: operation.ID, State: state, ExpiresAt: operation.ExpiresAt, URL: s.configuration.Origin + browserPrefix + "/" + operation.ID}
}

func (s *Service) ManagerStatus(ctx context.Context, manager, id string) (*Status, error) {
	operation, err := s.store.read(ctx, id)
	if err != nil {
		return nil, err
	}
	if operation.Manager != manager || !visible(operation, time.Now()) {
		return nil, errOperationGone
	}
	return s.status(operation), nil
}

// visible reports whether the manager may still read the operation: a pending one until it
// expires, any other state for the retention period after expiry, so a late poll or a retry
// still learns the outcome.
func visible(operation *Operation, now time.Time) bool {
	if operation.State == pending {
		return now.Before(operation.ExpiresAt)
	}
	return now.Before(operation.ExpiresAt.Add(retention))
}

// Withdraw ends a pending operation for its manager, for example after the person declined the
// elicitation or the agent's task was cancelled. A finished operation keeps its outcome.
func (s *Service) Withdraw(ctx context.Context, manager, id string) (*Status, error) {
	operation, err := s.store.read(ctx, id)
	if err != nil {
		return nil, err
	}
	if operation.Manager != manager || !visible(operation, time.Now()) {
		return nil, errOperationGone
	}
	switch operation.State {
	case complete, cancelled:
		return s.status(operation), nil
	case pending:
	default:
		return nil, errOutcomeUncertain
	}
	operation.State = cancelled
	if err := s.store.put(ctx, operation); err != nil {
		return nil, err
	}
	s.audit(operation, Person{}, "withdrawn")
	return s.status(operation), nil
}

func (s *Service) owned(ctx context.Context, person Person, id string) (*Operation, error) {
	operation, err := s.store.read(ctx, id)
	if err != nil {
		return nil, err
	}
	if operation.Person != person {
		return nil, errSignInMismatch
	}
	prefixes, listed := s.configuration.Managers[operation.Manager]
	if !listed || !slices.ContainsFunc(prefixes, func(prefix string) bool {
		return strings.HasPrefix(operation.Secret, prefix) && len(operation.Secret) > len(prefix)
	}) {
		return nil, errOperationGone
	}
	if !time.Now().Before(operation.ExpiresAt) {
		return nil, errOperationGone
	}
	uid, err := s.target(ctx, operation.Create)
	if err != nil {
		return nil, err
	}
	if uid != operation.NamespaceUID {
		return nil, errOperationChanged
	}
	return operation, nil
}

func (s *Service) Confirm(ctx context.Context, person Person, token, id string) (*Confirmation, error) {
	operation, err := s.owned(ctx, person, id)
	var confirmation *Confirmation
	if err == nil {
		confirmation, err = s.confirm(ctx, token, operation)
	}
	if err != nil {
		s.refuse(ctx, operation, id, person, "confirm", err)
		return nil, err
	}
	return confirmation, nil
}

func (s *Service) confirm(ctx context.Context, token string, operation *Operation) (*Confirmation, error) {
	if operation.State == pending {
		caller, err := s.users.ForToken(token)
		if err != nil {
			return nil, refused(errTokenRejected, "no Kubernetes client for the person's token")
		}
		verb := "create"
		if operation.Replace {
			verb = "update"
		}
		allowed, err := sharedk8s.ReviewAccess(ctx, caller.Clientset, authorizationv1.ResourceAttributes{Verb: verb, Resource: "secrets", Namespace: operation.Namespace, Name: operation.Secret})
		if apierrors.IsUnauthorized(err) {
			return nil, refused(errTokenRejected, "access review: "+statusReason(err))
		}
		if err != nil {
			return nil, refused(errDependencyUnavailable, "access review failed: "+statusReason(err))
		}
		if !allowed {
			return nil, refused(errSecretWriteDenied, "access review denied "+verb+" on the Secret")
		}
		if operation.Replace && operation.ExpectedVersion == "" {
			secrets := caller.Clientset.CoreV1().Secrets(operation.Namespace)
			_, err := secrets.Create(ctx, secretFor(operation, nil), metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
			if !apierrors.IsAlreadyExists(err) {
				if err != nil {
					return nil, writeError(err)
				}
				return nil, errOperationChanged
			}
			prepared, err := secrets.Update(ctx, secretFor(operation, nil), metav1.UpdateOptions{DryRun: []string{metav1.DryRunAll}})
			if err != nil {
				return nil, writeError(err)
			}
			if prepared.ResourceVersion == "" {
				return nil, errOperationChanged
			}
			operation.ExpectedVersion = prepared.ResourceVersion
			if err := s.store.put(ctx, operation); err != nil {
				return nil, err
			}
		}
	}
	return &Confirmation{Create: operation.Create, ID: operation.ID, Version: operation.Version, Manager: operation.Manager, Installation: s.configuration.Installation, State: s.status(operation).State, ExpiresAt: operation.ExpiresAt, Confirmation: operation.Confirmation}, nil
}

func (s *Service) Cancel(ctx context.Context, person Person, id, version string) error {
	operation, err := s.owned(ctx, person, id)
	if err == nil {
		err = s.cancel(ctx, person, operation, version)
	}
	if err != nil {
		s.refuse(ctx, operation, id, person, "cancel", err)
	}
	return err
}

func (s *Service) cancel(ctx context.Context, person Person, operation *Operation, version string) error {
	if version == "" || operation.Version != version || operation.State != pending {
		return errOperationChanged
	}
	operation.State = cancelled
	if err := s.store.put(ctx, operation); err != nil {
		return err
	}
	s.audit(operation, person, cancelled)
	return nil
}

type Save struct {
	Version      string                     `json:"version" doc:"The version from the confirmation."`
	Confirmation string                     `json:"confirmation" doc:"The confirmation digest the person saw."`
	Values       map[string]json.RawMessage `json:"values" doc:"One entry per field: strings and files as strings, booleans as booleans, numbers as a number or a string holding one. The Secret keeps the exact text."`
}

type audit struct {
	Operation string    `json:"operation"`
	At        time.Time `json:"at"`
	Person    Person    `json:"person"`
	Manager   string    `json:"manager"`
	Namespace string    `json:"namespace"`
	Name      string    `json:"name"`
	Mode      string    `json:"mode"`
	Outcome   string    `json:"outcome"`
	// Step names the browser step a refusal answered; records of a claimed write have none.
	Step string `json:"step,omitempty"`
}

func (s *Service) entry(operation *Operation, person Person, outcome string) audit {
	return audit{Operation: operation.ID, At: time.Now(), Person: person, Manager: operation.Manager, Namespace: operation.Namespace, Name: operation.Secret, Mode: operation.Mode, Outcome: outcome}
}

// audit writes an event to the log only, for actions that need no per-operation record.
func (s *Service) audit(operation *Operation, person Person, outcome string) {
	logAudit(s.entry(operation, person, outcome))
}

// refuse logs a refused browser call with its reason. Refusals keep no audit record, so an
// unauthenticated caller cannot fill the audit quota.
func (s *Service) refuse(ctx context.Context, operation *Operation, id string, person Person, step string, err error) {
	if operation == nil {
		operation, _ = s.store.read(ctx, id)
	}
	entry := audit{Operation: id, At: time.Now(), Person: person, Outcome: "refused"}
	if operation != nil {
		entry = s.entry(operation, person, entry.Outcome)
	}
	if errors.Is(err, errSignInMismatch) {
		entry.Outcome = "refused-owner"
	}
	entry.Step = step
	logAudit(entry, reasonOf(err))
}

// logAudit writes the event; reason is set only for refusals.
func logAudit(entry audit, reason ...string) {
	attributes := []any{"operation", entry.Operation, "outcome", entry.Outcome, "person_issuer", entry.Person.Issuer, "person_subject", entry.Person.Subject, "manager", entry.Manager, "namespace", entry.Namespace, "secret", entry.Name, "mode", entry.Mode}
	if entry.Step != "" {
		attributes = append(attributes, "step", entry.Step)
	}
	if len(reason) > 0 {
		attributes = append(attributes, "reason", strings.Join(reason, "; "))
	}
	slog.Info("credential audit", attributes...)
	auditEvents.WithLabelValues(entry.Outcome).Inc()
}

// statusReason names a Kubernetes API error by its status reason and code, never its message,
// which may repeat request content.
func statusReason(err error) string {
	var status apierrors.APIStatus
	if errors.As(err, &status) {
		return fmt.Sprintf("%s (%d)", status.Status().Reason, status.Status().Code)
	}
	return "no API status"
}

func (s *Service) record(ctx context.Context, operation *Operation, person Person, outcome string) error {
	entry := s.entry(operation, person, outcome)
	logAudit(entry)
	body, _ := json.Marshal(entry)
	_, err := s.store.maps.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{GenerateName: "audit-", Labels: map[string]string{auditLabel: labelEnabled, auditOperationLabel: operation.ID}}, Immutable: new(true), Data: map[string]string{"audit": string(body)}}, metav1.CreateOptions{})
	if err != nil {
		return errDependencyUnavailable
	}
	return nil
}

// secretFor carries the confirmed namespace's identity, which the chart's admission policy
// compares with the namespace at write time, so a namespace recreated under the same name after
// the confirmation refuses the write.
func secretFor(operation *Operation, data map[string][]byte) *corev1.Secret {
	namespaceUID, organizationUID, _ := strings.Cut(operation.NamespaceUID, ":")
	annotations := map[string]string{operationAnnotation: operation.ID, namespaceUIDAnnotation: namespaceUID}
	if organizationUID != "" {
		annotations[organizationUIDAnnotation] = organizationUID
	}
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: operation.Secret, Namespace: operation.Namespace, Annotations: annotations}, Type: corev1.SecretTypeOpaque, Data: data}
}

func writeError(err error) error {
	reason := "Secret write: " + statusReason(err)
	switch {
	case apierrors.IsUnauthorized(err):
		return refused(errTokenRejected, reason)
	case apierrors.IsForbidden(err):
		return refused(errSecretWriteDenied, reason)
	case apierrors.IsConflict(err) || apierrors.IsAlreadyExists(err) || apierrors.IsNotFound(err):
		return refused(errOperationChanged, reason)
	case apierrors.IsInvalid(err) || apierrors.IsBadRequest(err):
		return refused(errMalformedRequest, reason)
	}
	return refused(errOutcomeUncertain, reason)
}

func (s *Service) Save(ctx context.Context, person Person, token, id string, request Save) (*Status, error) {
	ctx, cancel := context.WithTimeout(ctx, saveBudget)
	defer cancel()
	operation, err := s.owned(ctx, person, id)
	var status *Status
	if err == nil {
		status, err = s.save(ctx, person, token, operation, request)
	}
	if err != nil && !errors.Is(err, errOutcomeUncertain) {
		s.refuse(ctx, operation, id, person, "save", err)
	}
	return status, err
}

// save keeps at most one attempt, one complete and one uncertain record per operation: the
// attempt follows the version-checked claim, so concurrent or repeated saves cannot add more.
// Refusals before the claim are only logged.
func (s *Service) save(ctx context.Context, person Person, token string, operation *Operation, request Save) (*Status, error) {
	recordCtx, cancelRecord := context.WithTimeout(context.WithoutCancel(ctx), writeBudget)
	defer cancelRecord()
	switch operation.State {
	case complete:
		return s.status(operation), nil
	case saving, uncertain:
		if operation.AppliedVersion == "" {
			return nil, errOutcomeUncertain
		}
		if err := s.record(recordCtx, operation, person, complete); err != nil {
			return nil, errOutcomeUncertain
		}
		operation.State = complete
		if err := s.store.put(recordCtx, operation); err != nil {
			return nil, errOutcomeUncertain
		}
		return s.status(operation), nil
	case pending:
	default:
		return nil, errOperationChanged
	}
	if request.Version == "" || request.Version != operation.Version || request.Confirmation != operation.Confirmation {
		return nil, errOperationChanged
	}
	if time.Until(operation.ExpiresAt) < 45*time.Second {
		return nil, errOperationChanged
	}
	data, err := fieldValues(operation.Fields, request.Values)
	if err != nil {
		return nil, err
	}
	caller, err := s.users.ForToken(token)
	if err != nil {
		return nil, refused(errTokenRejected, "no Kubernetes client for the person's token")
	}
	secrets := caller.Clientset.CoreV1().Secrets(operation.Namespace)
	secret := secretFor(operation, data)
	if operation.Replace {
		if operation.ExpectedVersion == "" {
			return nil, errOperationChanged
		}
		secret.ResourceVersion = operation.ExpectedVersion
		if _, err := secrets.Update(ctx, secret, metav1.UpdateOptions{DryRun: []string{metav1.DryRunAll}}); err != nil {
			return nil, writeError(err)
		}
	} else if _, err := secrets.Create(ctx, secret, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}}); err != nil {
		return nil, writeError(err)
	}
	if time.Until(operation.ExpiresAt) < 45*time.Second {
		return nil, errOperationChanged
	}
	uid, err := s.target(ctx, operation.Create)
	if err != nil {
		return nil, err
	}
	if uid != operation.NamespaceUID {
		return nil, errOperationChanged
	}
	operation.State, operation.SavingSince = saving, time.Now()
	if err := s.store.put(ctx, operation); err != nil {
		return nil, err
	}
	release := func(answer error) (*Status, error) {
		operation.State, operation.SavingSince = pending, time.Time{}
		if s.store.put(recordCtx, operation) != nil {
			return nil, errOutcomeUncertain
		}
		return nil, answer
	}
	if err := s.record(recordCtx, operation, person, "attempt"); err != nil {
		return release(errDependencyUnavailable)
	}
	writeCtx, cancelWrite := context.WithTimeout(context.WithoutCancel(ctx), writeBudget)
	defer cancelWrite()
	var written *corev1.Secret
	if operation.Replace {
		written, err = secrets.Update(writeCtx, secret, metav1.UpdateOptions{})
	} else {
		written, err = secrets.Create(writeCtx, secret, metav1.CreateOptions{})
	}
	if err != nil {
		if answer := writeError(err); !errors.Is(answer, errOutcomeUncertain) {
			return release(answer)
		}
		operation.State = uncertain
		_ = s.store.put(recordCtx, operation)
		_ = s.record(recordCtx, operation, person, uncertain)
		return nil, errOutcomeUncertain
	}
	operation.AppliedVersion = written.ResourceVersion
	if err := s.store.put(recordCtx, operation); err != nil {
		return nil, errOutcomeUncertain
	}
	if err := s.record(recordCtx, operation, person, complete); err != nil {
		return nil, errOutcomeUncertain
	}
	operation.State = complete
	if err := s.store.put(recordCtx, operation); err != nil {
		return nil, errOutcomeUncertain
	}
	return s.status(operation), nil
}
