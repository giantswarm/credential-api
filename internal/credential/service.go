package credential

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/giantswarm/mcp-oauth/providers/oidc"
	sharedk8s "github.com/giantswarm/mcp-toolkit/k8s"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apiserver/pkg/authentication/serviceaccount"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
)

type Config struct {
	Installation   string        `json:"installation"`
	Origin         string        `json:"origin"`
	Namespace      string        `json:"namespace"`
	Audience       string        `json:"audience"`
	Capacity       int64         `json:"capacity"`
	AuditCapacity  int64         `json:"auditCapacity"`
	AuditRetention time.Duration `json:"-"`
	IdentifierKey  []byte        `json:"-"`
	// CommitRecipients are the age public keys commit mode may encrypt for; empty refuses commit
	// mode.
	CommitRecipients []string `json:"commitRecipients"`
	// NamespaceSelector selects, by their labels, the namespaces credential-api opens operations
	// in and lists credentials of.
	NamespaceSelector *metav1.LabelSelector `json:"namespaceSelector"`
}

// Manager is the ServiceAccount identity established by TokenReview. Username and UID own its
// operations; access reviews use all verified attributes.
type Manager struct {
	Username string
	UID      string
	Groups   []string
	Extra    map[string]authorizationv1.ExtraValue
}

type Service struct {
	configuration Config
	admin         kubernetes.Interface
	users         *sharedk8s.UserClients
	store         *Store
	lists         *lists
	namespaces    *servedNamespaces
}

// Run keeps the names of stored operations in memory, so sign-in can refuse an unknown operation
// without an API call, and removes expired operations and audit records every interval, until
// ctx ends.
func (s *Service) Run(ctx context.Context, interval time.Duration) {
	s.store.Run(ctx, interval)
}

// known reports whether id names a stored operation, without an API call once the watch synced.
func (s *Service) known(ctx context.Context, id string) bool { return s.store.known(ctx, id) }

// exists reads the operation, answering errOperationGone for an unknown or malformed id.
func (s *Service) exists(ctx context.Context, id string) error {
	_, err := s.store.read(ctx, id)
	return err
}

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
	if !validOrigin(configuration.Origin) || configuration.Installation == "" || configuration.Audience == "" || len(validation.IsDNS1123Label(configuration.Namespace)) > 0 || configuration.Capacity < 1 || configuration.Capacity > 256 || len(configuration.IdentifierKey) < 32 || configuration.AuditCapacity < 1 || configuration.AuditCapacity+configuration.Capacity*(1+retainedPerCapacity)+16 > quotaConfigMaps || configuration.AuditRetention < time.Hour {
		return nil, errMalformedRequest
	}
	namespaces, err := newServedNamespaces(configuration.NamespaceSelector)
	if err != nil {
		return nil, err
	}
	for _, recipient := range configuration.CommitRecipients {
		if _, err := age.ParseX25519Recipient(recipient); err != nil { //nolint:staticcheck // Commit recipients must match the chart's X25519-only SOPS key contract.
			return nil, errMalformedRequest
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
	store, err := newStore(admin, names, configuration)
	if err != nil {
		return nil, err
	}
	service := &Service{configuration: configuration, admin: admin, users: users, store: store, namespaces: namespaces}
	service.lists = &lists{service: service}
	return service, nil
}

func (s *Service) AuthenticateManager(ctx context.Context, token string) (Manager, error) {
	manager, err := s.authenticateManager(ctx, token)
	if err != nil {
		refuseManager(manager, nil, err)
		return Manager{}, err
	}
	return manager, nil
}

// authenticateManager returns the manager as soon as TokenReview establishes it, also with a
// refusal, so the log names who was refused. Namespace access is reviewed separately.
func (s *Service) authenticateManager(ctx context.Context, token string) (Manager, error) {
	if token == "" {
		return Manager{}, refused(errManagerUnauthenticated, "no bearer token")
	}
	review, err := s.admin.AuthenticationV1().TokenReviews().Create(ctx, &authenticationv1.TokenReview{Spec: authenticationv1.TokenReviewSpec{Token: token, Audiences: []string{s.configuration.Audience}}}, metav1.CreateOptions{})
	if err != nil {
		return Manager{}, refused(errDependencyUnavailable, "token review failed: "+statusReason(err))
	}
	if !review.Status.Authenticated || review.Status.Error != "" || !slices.Contains(review.Status.Audiences, s.configuration.Audience) {
		return Manager{}, refused(errManagerUnauthenticated, "token not authenticated for the audience")
	}
	user := review.Status.User
	manager := Manager{Username: user.Username, UID: user.UID, Groups: user.Groups, Extra: make(map[string]authorizationv1.ExtraValue, len(user.Extra))}
	for key, values := range user.Extra {
		manager.Extra[key] = authorizationv1.ExtraValue(values)
	}
	if _, _, err := serviceaccount.SplitUsername(manager.Username); err != nil || manager.UID == "" {
		return manager, refused(errManagerUnauthenticated, "token identity is not a ServiceAccount with a UID")
	}
	claims, parseErr := oidc.ParseUnverifiedClaims(token)
	issuedAt, issuedOK := claims["iat"].(float64)
	expires, expiresOK := claims["exp"].(float64)
	if parseErr != nil || !issuedOK || !expiresOK || expires-issuedAt > 3600 || expires <= issuedAt {
		return manager, refused(errManagerUnauthenticated, "token lifetime above one hour or unreadable")
	}
	return manager, nil
}

// authorizeManager asks Kubernetes, with a SubjectAccessReview for the manager's verified
// identity, whether it may create credential.giantswarm.io operations for secret in namespace, so
// RBAC resourceNames can scope a manager to named Secrets. The answer is decided as the API server
// decides a webhook authorizer's: Allow stands with an evaluation error, anything else refuses.
func (s *Service) authorizeManager(ctx context.Context, manager Manager, namespace, secret string) error {
	review, err := s.admin.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User: manager.Username, UID: manager.UID, Groups: manager.Groups, Extra: manager.Extra,
			ResourceAttributes: &authorizationv1.ResourceAttributes{Namespace: namespace, Verb: "create", Group: credentialGroup, Version: credentialVersion, Resource: "operations", Name: secret},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		return refused(errDependencyUnavailable, "manager access review failed: "+statusReason(err))
	}
	if decision, _, _ := sharedk8s.ReviewDecision(review.Status); decision != authorizer.DecisionAllow {
		return refused(errManagerRefused, "access review denied create on operations")
	}
	return nil
}

// target is the identity of a served namespace: its UID. A namespace that does not exist or is
// being deleted is not served.
func (s *Service) target(ctx context.Context, name string) (string, error) {
	namespace, err := s.admin.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return "", refused(errNamespaceNotServed, "namespace not found")
	}
	if err != nil {
		return "", refused(errDependencyUnavailable, "namespace read: "+statusReason(err))
	}
	if namespace.DeletionTimestamp != nil {
		return "", refused(errNamespaceNotServed, "namespace being deleted")
	}
	if !s.namespaces.serves(namespace) {
		return "", refused(errNamespaceNotServed, "namespace not selected")
	}
	return string(namespace.UID), nil
}

func (s *Service) Open(ctx context.Context, manager Manager, request Create) (*Status, error) {
	status, err := s.open(ctx, manager, request)
	if err != nil {
		refuseManager(manager, &request, err)
	}
	return status, err
}

func (s *Service) open(ctx context.Context, manager Manager, request Create) (*Status, error) {
	if err := validateMode(request, s.configuration.CommitRecipients); err != nil {
		return nil, err
	}
	if err := validateCreate(request); err != nil {
		return nil, err
	}
	consumers, err := canonicalConsumers(request.Consumers)
	if err != nil {
		return nil, err
	}
	request.Consumers = consumers
	// The manager's rights in the namespace are reviewed before the namespace is read, so a
	// manager learns nothing of a namespace it may not use.
	if err := s.authorizeManager(ctx, manager, request.Namespace, request.Secret); err != nil {
		return nil, err
	}
	namespaceUID, err := s.target(ctx, request.Namespace)
	if err != nil {
		return nil, err
	}
	// The manager learns of a missing list before the person is sent anywhere; the save checks
	// again because the list can be deleted in between.
	if err := s.lists.exists(ctx, request.Namespace); err != nil {
		return nil, err
	}
	operation := &Operation{Create: request, ID: identifier(s.configuration.IdentifierKey, manager, request), Name: secretName(request), Manager: manager.Username, ManagerUID: manager.UID, ManagerGroups: manager.Groups, ManagerExtra: manager.Extra, NamespaceUID: namespaceUID, ExpiresAt: time.Now().Add(lifetime), State: pending, Confirmation: digest(request)}
	prepared, err := s.store.prepare(ctx, operation)
	if err != nil {
		return nil, err
	}
	status := s.status(prepared)
	if prepared == operation {
		operationsOpened.Inc()
		status.created = true
	}
	return status, nil
}

// status names the Secret and its list entry only once the operation is complete, so a manager
// cannot reference a new credential before the person saved it.
func (s *Service) status(operation *Operation) *Status {
	now := time.Now()
	status := &Status{ID: operation.ID, State: operation.stateAt(now), Mode: operation.Mode, FileState: operation.fileAt(now), ExpiresAt: operation.ExpiresAt, URL: s.configuration.Origin + browserPrefix + "/" + operation.ID}
	if status.State == complete {
		status.Secret, status.Destinations = operation.name(), operation.Destinations
	}
	return status
}

// managed reads an operation its manager may still see: one it opened, in a namespace where it is
// still allowed to open operations.
func (s *Service) managed(ctx context.Context, manager Manager, id string) (*Operation, error) {
	operation, err := s.store.read(ctx, id)
	if err != nil {
		return nil, err
	}
	if operation.Manager != manager.Username || operation.ManagerUID != manager.UID || !operation.visible(time.Now()) {
		return nil, errOperationGone
	}
	if err := s.authorizeManager(ctx, manager, operation.Namespace, operation.Secret); err != nil {
		return operation, err
	}
	s.settle(ctx, operation)
	return operation, nil
}

// settle decides a write that outlived its save, after a restart or a lost answer. An apply write
// with its receipt finishes: its entry is added. A commit operation's file decides it: stored by
// this attempt, the operation completes; otherwise it goes back to pending. A failed read leaves
// it saving for the next read to decide.
func (s *Service) settle(ctx context.Context, operation *Operation) {
	if operation.Mode == modeApply && operation.recoverable() && operation.abandoned(time.Now()) {
		_, _ = s.finish(ctx, operation.Person, operation)
		return
	}
	if operation.Mode != modeCommit || !operation.abandoned(time.Now()) {
		return
	}
	if !operation.recoverable() && operation.addsDestinations() {
		operation.release()
		_ = s.store.put(ctx, operation)
		return
	}
	if !operation.recoverable() {
		version, found, err := s.store.fileOf(ctx, operation)
		if err != nil {
			return
		}
		if !found {
			operation.release()
			if s.store.put(ctx, operation) == nil {
				logAudit(eventFor(operation, operation.Person, outcomeRefused), "file not stored by the abandoned attempt")
			}
			return
		}
		operation.receipt(version)
		if s.store.put(ctx, operation) != nil {
			return
		}
	}
	_, _ = s.finish(ctx, operation.Person, operation)
}

func (s *Service) ManagerStatus(ctx context.Context, manager Manager, id string) (*Status, error) {
	operation, err := s.managed(ctx, manager, id)
	if err != nil {
		if operation != nil {
			s.refuseManaged(manager, operation, err)
		}
		return nil, err
	}
	return s.status(operation), nil
}

// Withdraw ends a pending operation for its manager, for example after the person declined the
// elicitation or the agent's task was cancelled. A finished operation keeps its outcome.
func (s *Service) Withdraw(ctx context.Context, manager Manager, id string) (*Status, error) {
	operation, err := s.managed(ctx, manager, id)
	if err != nil {
		if operation != nil {
			s.refuseManaged(manager, operation, err)
		}
		return nil, err
	}
	changed, err := operation.cancel()
	if err != nil {
		return nil, err
	}
	if changed {
		if err := s.store.put(ctx, operation); err != nil {
			return nil, err
		}
		logEvent(operation, Person{}, outcomeWithdrawn)
	}
	return s.status(operation), nil
}

// FetchFile returns a complete commit operation's encrypted file to its manager until receipt is
// acknowledged or the file expires. Unavailable files share one answer; dependency failures are
// retryable.
func (s *Service) FetchFile(ctx context.Context, manager Manager, id string) (*File, error) {
	operation, err := s.managed(ctx, manager, id)
	var file []byte
	if err == nil {
		file, err = s.fetch(ctx, operation)
	}
	if err != nil {
		s.refuseManaged(manager, operation, err)
		if errors.Is(err, errDependencyUnavailable) {
			return nil, err
		}
		return nil, errOperationGone
	}
	logEvent(operation, Person{}, outcomeFileFetched)
	return &File{Content: file, ETag: fileETag(operation)}, nil
}

func fileETag(operation *Operation) string { return `"` + operation.WriteResourceVersion + `"` }

func (s *Service) fetch(ctx context.Context, operation *Operation) ([]byte, error) {
	if state := operation.fileAt(time.Now()); state != fileWaiting {
		return nil, refused(errOperationGone, fileRefusal(operation, state))
	}
	return s.store.readFile(ctx, operation)
}

// AcknowledgeFile deletes a waiting file after its manager has opened the pull request carrying
// it. Repeated acknowledgements succeed without another state change.
func (s *Service) AcknowledgeFile(ctx context.Context, manager Manager, id string, ifMatch []string) error {
	operation, err := s.managed(ctx, manager, id)
	if err == nil {
		err = s.acknowledgeFile(ctx, operation, ifMatch)
	}
	if err != nil {
		s.refuseManaged(manager, operation, err)
		if errors.Is(err, errDependencyUnavailable) || errors.Is(err, errFilePreconditionRequired) || errors.Is(err, errFilePreconditionFailed) || errors.Is(err, errFilePreconditionInvalid) {
			return err
		}
		return errOperationGone
	}
	return nil
}

func (s *Service) acknowledgeFile(ctx context.Context, operation *Operation, ifMatch []string) error {
	state := operation.fileAt(time.Now())
	if state != fileAcknowledged && state != fileWaiting {
		return refused(errOperationGone, fileRefusal(operation, state))
	}
	if err := matchFileETag(ifMatch, fileETag(operation)); err != nil {
		return err
	}
	if state == fileAcknowledged {
		return nil
	}
	if err := s.store.deleteFile(ctx, operation); err != nil {
		return err
	}
	operation.FileState = fileAcknowledged
	if err := s.store.put(ctx, operation); err != nil {
		return refused(errDependencyUnavailable, "file deleted, acknowledgement not recorded")
	}
	logEvent(operation, Person{}, outcomeFileAcknowledged)
	return nil
}

func fileRefusal(operation *Operation, state string) string {
	switch {
	case operation.Mode != modeCommit:
		return "not a commit operation"
	case operation.State != complete:
		return "operation not complete"
	}
	return "file " + state
}

// refuseManaged logs a refused call on an operation with its reason; operation is nil when it
// could not be read for the manager.
func (s *Service) refuseManaged(manager Manager, operation *Operation, err error) {
	var request *Create
	if operation != nil {
		request = &operation.Create
	}
	refuseManager(manager, request, err)
}

func (s *Service) owned(ctx context.Context, person Person, id string) (*Operation, error) {
	operation, err := s.store.read(ctx, id)
	if err != nil {
		return nil, err
	}
	if operation.Person != person {
		return nil, errSignInMismatch
	}
	if operation.expired(time.Now()) {
		return nil, errOperationGone
	}
	// A manager that lost its rights in the namespace leaves its operations without a way to save.
	if err := s.authorizeManager(ctx, Manager{Username: operation.Manager, UID: operation.ManagerUID, Groups: operation.ManagerGroups, Extra: operation.ManagerExtra}, operation.Namespace, operation.Secret); err != nil {
		if errors.Is(err, errManagerRefused) {
			return nil, refused(errOperationGone, "manager no longer allowed in the namespace")
		}
		return nil, err
	}
	if err := s.sameNamespace(ctx, operation); err != nil {
		return nil, err
	}
	s.settle(ctx, operation)
	return operation, nil
}

// sameNamespace refuses an operation whose namespace was recreated since it was opened.
func (s *Service) sameNamespace(ctx context.Context, operation *Operation) error {
	uid, err := s.target(ctx, operation.Namespace)
	if err != nil {
		return err
	}
	if uid != operation.NamespaceUID {
		return errOperationChanged
	}
	return nil
}

func (s *Service) Confirmation(ctx context.Context, person Person, token, id string) (*Confirmation, error) {
	operation, err := s.owned(ctx, person, id)
	var confirmation *Confirmation
	if err == nil {
		confirmation, err = s.prepareConfirmation(ctx, token, operation)
	}
	if operation != nil && operation.Mode == modeCommit && errors.Is(err, errOutcomeUncertain) {
		err = refused(errDependencyUnavailable, reasonOf(err))
	}
	if err != nil {
		s.refuse(ctx, operation, id, person, stepConfirm, err)
		return nil, err
	}
	return confirmation, nil
}

func (s *Service) prepareConfirmation(ctx context.Context, token string, operation *Operation) (*Confirmation, error) {
	if operation.State == pending {
		write, err := s.writer(token, operation)
		if err != nil {
			return nil, err
		}
		changed, err := write.prepareConfirmation(ctx)
		if err != nil {
			return nil, err
		}
		if changed {
			if err := s.store.put(ctx, operation); err != nil {
				return nil, err
			}
		}
	}
	shown := operation.Create
	shown.Secret = operation.name()
	return &Confirmation{Create: shown, ID: operation.ID, Version: operation.Version, Manager: operation.Manager, Installation: s.configuration.Installation, State: operation.stateAt(time.Now()), ExpiresAt: operation.ExpiresAt, Confirmation: operation.Confirmation}, nil
}

func (s *Service) Cancel(ctx context.Context, person Person, id, version string) error {
	operation, err := s.owned(ctx, person, id)
	if err == nil {
		err = s.cancel(ctx, person, operation, version)
	}
	if err != nil {
		s.refuse(ctx, operation, id, person, stepCancel, err)
	}
	return err
}

func (s *Service) cancel(ctx context.Context, person Person, operation *Operation, version string) error {
	if version == "" || operation.Version != version || operation.State != pending {
		return errOperationChanged
	}
	_, _ = operation.cancel()
	if err := s.store.put(ctx, operation); err != nil {
		return err
	}
	logEvent(operation, person, outcomeCancelled)
	return nil
}

type Save struct {
	Version      string                     `json:"version" doc:"The version from the confirmation."`
	Confirmation string                     `json:"confirmation" doc:"The confirmation digest the person saw."`
	Values       map[string]json.RawMessage `json:"values" doc:"One entry per field: strings and files as strings, booleans as booleans, numbers as a number or a string holding one. The Secret keeps the exact text."`
}

func (s *Service) Save(ctx context.Context, person Person, token, id string, request Save) (*Status, error) {
	ctx, cancel := context.WithTimeout(ctx, saveBudget)
	defer cancel()
	operation, err := s.owned(ctx, person, id)
	var status *Status
	if err == nil {
		status, err = s.save(ctx, person, token, operation, request)
	}
	if operation != nil && operation.Mode == modeCommit && errors.Is(err, errOutcomeUncertain) {
		err = refused(errDependencyUnavailable, reasonOf(err))
	}
	if err != nil && !errors.Is(err, errOutcomeUncertain) {
		s.refuse(ctx, operation, id, person, stepSave, err)
	}
	return status, err
}

// save keeps at most one attempt, one complete and one uncertain record per operation: the
// attempt follows the version-checked claim, so concurrent or repeated saves cannot add more.
// Refusals before the claim are only logged.
func (s *Service) save(ctx context.Context, person Person, token string, operation *Operation, request Save) (*Status, error) {
	switch {
	case operation.State == complete:
		return s.status(operation), nil
	case operation.recoverable():
		recordCtx, cancelRecord := context.WithTimeout(context.WithoutCancel(ctx), writeBudget)
		defer cancelRecord()
		return s.finish(recordCtx, person, operation)
	case operation.guarded() && operation.Mode == modeCommit:
		return nil, errOperationChanged
	case operation.guarded():
		return nil, errOutcomeUncertain
	case operation.State != pending:
		return nil, errOperationChanged
	}
	if request.Version == "" || request.Version != operation.Version || request.Confirmation != operation.Confirmation || !operation.savable(time.Now()) {
		return nil, errOperationChanged
	}
	data, err := saveValues(operation, request.Values)
	if err != nil {
		return nil, err
	}
	write, err := s.writer(token, operation)
	if err != nil {
		return nil, err
	}
	if err := write.check(ctx, data); err != nil {
		// A Secret written since the confirmation conflicts; the reload pins its new version.
		if errors.Is(err, errOperationChanged) && operation.ExpectedVersion != "" {
			operation.ExpectedVersion = ""
			_ = s.store.put(ctx, operation)
		}
		return nil, err
	}
	if !operation.savable(time.Now()) {
		return nil, errOperationChanged
	}
	if err := s.sameNamespace(ctx, operation); err != nil {
		return nil, err
	}
	if err := s.lists.exists(ctx, operation.Namespace); err != nil {
		return nil, err
	}
	recordCtx, cancelRecord := context.WithTimeout(context.WithoutCancel(ctx), saveBudget)
	defer cancelRecord()
	operation.startSave(time.Now())
	if err := s.store.put(ctx, operation); err != nil {
		return nil, err
	}
	release := func(answer error) (*Status, error) {
		operation.release()
		// A Secret written since the confirmation conflicts; the reload pins its new version.
		if errors.Is(answer, errOperationChanged) {
			operation.ExpectedVersion = ""
		}
		if s.store.put(recordCtx, operation) != nil {
			return nil, errOutcomeUncertain
		}
		return nil, answer
	}
	if err := s.record(recordCtx, operation, person, outcomeAttempt); err != nil {
		return release(errDependencyUnavailable)
	}
	writeCtx, cancelWrite := context.WithTimeout(recordCtx, writeBudget)
	defer cancelWrite()
	receipt, err := write.write(writeCtx, data)
	if err != nil {
		if !errors.Is(err, errOutcomeUncertain) {
			return release(err)
		}
		operation.markUncertain()
		_ = s.store.put(recordCtx, operation)
		_ = s.record(recordCtx, operation, person, outcomeUncertain)
		return nil, errOutcomeUncertain
	}
	operation.receipt(receipt)
	if err := s.store.put(recordCtx, operation); err != nil {
		return nil, errOutcomeUncertain
	}
	return s.finish(recordCtx, person, operation)
}

// saveValues reads the values the person entered; an operation that only allows destinations
// takes none.
func saveValues(operation *Operation, values map[string]json.RawMessage) (map[string][]byte, error) {
	if !operation.addsDestinations() {
		return fieldValues(operation.Fields, values)
	}
	if len(values) > 0 {
		return nil, errMalformedRequest
	}
	return nil, nil
}

// finish completes a write whose receipt is stored, also after a restart, without writing the
// Secret again. An apply value write adds its destinations to the credential's entry here, after
// the Secret: the addition is idempotent, so a failed one is repeated by the next save.
func (s *Service) finish(ctx context.Context, person Person, operation *Operation) (*Status, error) {
	if operation.Mode == modeApply && !operation.addsDestinations() && operation.Destinations == nil {
		entry, _, err := s.lists.writeEntry(ctx, operation)
		if err != nil {
			return nil, refused(errEntryPending, reasonOf(err))
		}
		operation.Destinations = entry
		if err := s.store.put(ctx, operation); err != nil {
			return nil, errOutcomeUncertain
		}
	}
	if err := s.record(ctx, operation, person, outcomeComplete); err != nil {
		return nil, errOutcomeUncertain
	}
	operation.complete()
	if err := s.store.put(ctx, operation); err != nil {
		return nil, errOutcomeUncertain
	}
	return s.status(operation), nil
}
