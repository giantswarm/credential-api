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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/restmapper"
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
	// CommitRecipients are the age public keys commit mode may encrypt for; empty refuses commit
	// mode.
	CommitRecipients []string `json:"commitRecipients"`
}

type Service struct {
	configuration Config
	admin         kubernetes.Interface
	users         *sharedk8s.UserClients
	store         *Store
	lists         *lists
}

// listInterval is how often credential-api looks for an organization namespace without a
// destination list.
const listInterval = time.Minute

// Run keeps the names of stored operations in memory, so sign-in can refuse an unknown operation
// without an API call, and removes expired operations and audit records every interval, until
// ctx ends. With tenancy it also keeps a destination list in every organization namespace.
func (s *Service) Run(ctx context.Context, interval time.Duration) {
	if s.configuration.Tenancy {
		go s.lists.run(ctx, listInterval)
	}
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
	if !validOrigin(configuration.Origin) || configuration.Installation == "" || configuration.Audience == "" || len(validation.IsDNS1123Label(configuration.Namespace)) > 0 || configuration.Capacity < 1 || configuration.Capacity > 256 || (!configuration.Tenancy && configuration.PlatformNamespace == "") || len(configuration.IdentifierKey) < 32 || configuration.AuditCapacity < 1 || configuration.AuditCapacity+configuration.Capacity*(1+retainedPerCapacity)+16 > quotaConfigMaps || configuration.AuditRetention < time.Hour {
		return nil, errMalformedRequest
	}
	for _, recipient := range configuration.CommitRecipients {
		if _, err := age.ParseX25519Recipient(recipient); err != nil { //nolint:staticcheck // Commit recipients must match the chart's X25519-only SOPS key contract.
			return nil, errMalformedRequest
		}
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
	store, err := newStore(admin, names, configuration)
	if err != nil {
		return nil, err
	}
	consumers, err := dynamic.NewForConfig(base)
	if err != nil {
		return nil, errDependencyUnavailable
	}
	service := &Service{configuration: configuration, admin: admin, users: users, store: store}
	service.lists = &lists{service: service, consumers: consumers, mapper: restmapper.NewDeferredDiscoveryRESTMapper(memory.NewMemCacheClient(admin.Discovery()))}
	return service, nil
}

func (s *Service) AuthenticateManager(ctx context.Context, token string) (string, error) {
	manager, err := s.authenticateManager(ctx, token)
	if err != nil {
		refuseManager(manager, nil, err)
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

// agentNamespaceLabel marks an Agent namespace: an organization's namespaces and the Platform public namespace, where
// people's agents run with the models, connectors and credentials they use. Only cluster-admins and
// agent-platform-operator can set a Namespace label.
const agentNamespaceLabel = "agent-platform.giantswarm.io/agents"

// target is the identity of the operation's namespace: its UID and its organization's UID. Without tenancy only the
// platform namespace is served. With tenancy, an organization's namespace needs that organization in the request,
// and a namespace without an organization is served only as an Agent namespace and without an organization.
func (s *Service) target(ctx context.Context, request Create) (string, error) {
	if !s.configuration.Tenancy && (request.Organization != "" || request.Namespace != s.configuration.PlatformNamespace) {
		return "", errMalformedRequest
	}
	namespace, err := s.admin.CoreV1().Namespaces().Get(ctx, request.Namespace, metav1.GetOptions{})
	if err != nil || namespace.DeletionTimestamp != nil {
		return "", errOperationGone
	}
	organization, organizationUID := namespace.Labels[organizationLabel], namespace.Labels["agent-platform.giantswarm.io/organization-uid"]
	if s.configuration.Tenancy {
		switch {
		case organization != "" && (organization != request.Organization || organizationUID == ""):
			return "", errMalformedRequest
		case organization == "" && (request.Organization != "" || namespace.Labels[agentNamespaceLabel] != "true"):
			return "", errMalformedRequest
		}
	}
	return string(namespace.UID) + ":" + organizationUID, nil
}

func (s *Service) Open(ctx context.Context, manager string, request Create) (*Status, error) {
	status, err := s.open(ctx, manager, request)
	if err != nil {
		refuseManager(manager, &request, err)
	}
	return status, err
}

func (s *Service) open(ctx context.Context, manager string, request Create) (*Status, error) {
	prefixes, ok := s.configuration.Managers[manager]
	if !ok {
		return nil, refused(errManagerRefused, "not a listed manager")
	}
	if err := validateMode(request, s.configuration.CommitRecipients); err != nil {
		return nil, err
	}
	if err := validateCreate(request, prefixes); err != nil {
		return nil, err
	}
	consumers, err := normalizeConsumers(request.Consumers)
	if err != nil {
		return nil, err
	}
	request.Consumers = consumers
	namespaceUID, err := s.target(ctx, request)
	if err != nil {
		return nil, err
	}
	operation := &Operation{Create: request, ID: identifier(s.configuration.IdentifierKey, manager, request), Name: secretName(request), Manager: manager, NamespaceUID: namespaceUID, ExpiresAt: time.Now().Add(lifetime), State: pending, Confirmation: digest(request)}
	operation, err = s.store.prepare(ctx, operation)
	if err != nil {
		return nil, err
	}
	operationsOpened.Inc()
	return s.status(operation), nil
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

// managed reads an operation its manager may still see.
func (s *Service) managed(ctx context.Context, manager, id string) (*Operation, error) {
	operation, err := s.store.read(ctx, id)
	if err != nil {
		return nil, err
	}
	if operation.Manager != manager || !operation.visible(time.Now()) {
		return nil, errOperationGone
	}
	s.settle(ctx, operation)
	return operation, nil
}

// settle decides a commit operation whose claimed write outlived the save, after a restart or a
// lost answer, by reading its file: stored by this attempt, the operation completes; otherwise it
// goes back to pending. A failed read leaves it saving for the next read to decide.
func (s *Service) settle(ctx context.Context, operation *Operation) {
	if operation.Mode != modeCommit || !operation.abandoned(time.Now()) {
		return
	}
	if !operation.recoverable() && operation.DestinationsOnly {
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

func (s *Service) ManagerStatus(ctx context.Context, manager, id string) (*Status, error) {
	operation, err := s.managed(ctx, manager, id)
	if err != nil {
		return nil, err
	}
	return s.status(operation), nil
}

// Withdraw ends a pending operation for its manager, for example after the person declined the
// elicitation or the agent's task was cancelled. A finished operation keeps its outcome.
func (s *Service) Withdraw(ctx context.Context, manager, id string) (*Status, error) {
	operation, err := s.managed(ctx, manager, id)
	if err != nil {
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
func (s *Service) FetchFile(ctx context.Context, manager, id string) (*File, error) {
	operation, err := s.managed(ctx, manager, id)
	var file []byte
	if err == nil {
		file, err = s.fetch(ctx, operation)
	}
	if err != nil {
		s.refuseFile(manager, operation, err)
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
func (s *Service) AcknowledgeFile(ctx context.Context, manager, id string, ifMatch []string) error {
	operation, err := s.managed(ctx, manager, id)
	if err == nil {
		err = s.acknowledgeFile(ctx, operation, ifMatch)
	}
	if err != nil {
		s.refuseFile(manager, operation, err)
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

// refuseFile logs a refused fetch or acknowledgement with its reason; operation is nil when it could
// not be read for the manager.
func (s *Service) refuseFile(manager string, operation *Operation, err error) {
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
	if !ownsSecret(s.configuration.Managers[operation.Manager], operation.Secret) || operation.expired(time.Now()) {
		return nil, errOperationGone
	}
	if err := s.sameNamespace(ctx, operation); err != nil {
		return nil, err
	}
	s.settle(ctx, operation)
	return operation, nil
}

// sameNamespace refuses an operation whose namespace was recreated since it was opened.
func (s *Service) sameNamespace(ctx context.Context, operation *Operation) error {
	uid, err := s.target(ctx, operation.Create)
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
		return nil, err
	}
	if !operation.savable(time.Now()) {
		return nil, errOperationChanged
	}
	if err := s.sameNamespace(ctx, operation); err != nil {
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

// saveValues reads the values the person entered; an operation that only adds destinations takes
// none.
func saveValues(operation *Operation, values map[string]json.RawMessage) (map[string][]byte, error) {
	if !operation.DestinationsOnly {
		return fieldValues(operation.Fields, values)
	}
	if len(values) > 0 {
		return nil, errMalformedRequest
	}
	return nil, nil
}

// finish completes a write whose receipt is stored, also after a restart, without writing again.
func (s *Service) finish(ctx context.Context, person Person, operation *Operation) (*Status, error) {
	if err := s.record(ctx, operation, person, outcomeComplete); err != nil {
		return nil, errOutcomeUncertain
	}
	operation.complete()
	if err := s.store.put(ctx, operation); err != nil {
		return nil, errOutcomeUncertain
	}
	return s.status(operation), nil
}
