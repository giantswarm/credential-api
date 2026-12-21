package credential

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"k8s.io/apiserver/pkg/authentication/user"

	"filippo.io/age"

	"github.com/giantswarm/mcp-oauth/providers/oidc"
	sharedk8s "github.com/giantswarm/mcp-toolkit/k8s"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apiserver/pkg/authentication/serviceaccount"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
)

type Config struct {
	Installation  string `json:"installation"`
	Origin        string `json:"origin"`
	Namespace     string `json:"namespace"`
	Audience      string `json:"audience"`
	Capacity      int64  `json:"capacity"`
	IdentifierKey []byte `json:"-"`
	// CommitRecipients are the age public keys commit mode may encrypt for; empty refuses commit
	// mode.
	CommitRecipients []string `json:"commitRecipients"`
	// SecretNamePrefix starts the name of every Secret credential-api writes, so a manager bound in
	// a namespace cannot have a Secret of another name there written through the page. It is a
	// valid generateName of at most names.MaxGeneratedNameLength characters, so cutting a
	// generateName that starts with it keeps it whole.
	SecretNamePrefix string `json:"secretNamePrefix"`
}

const (
	// credentialGroup is the API group of the virtual resource RBAC authorizes managers on: they
	// create operations. It is not served.
	credentialGroup   = "credential.giantswarm.io" // #nosec G101 -- An API group, not a credential.
	credentialVersion = "v1"
)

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
	// base is credential-api's own client configuration; a person's write impersonates them on it.
	base  *rest.Config
	store *Store
}

// Run keeps the names of stored operations in memory, so sign-in can refuse an unknown operation
// without an API call, and removes expired operations every interval, until ctx ends.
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
	if !validOrigin(configuration.Origin) || configuration.Installation == "" || configuration.Audience == "" || len(validation.IsDNS1123Label(configuration.Namespace)) > 0 || configuration.Capacity < 1 || configuration.Capacity > 256 || len(configuration.IdentifierKey) < 32 || configuration.Capacity*(1+retainedPerCapacity)+16 > quotaConfigMaps || !validSecretNamePrefix(configuration.SecretNamePrefix) {
		return nil, errMalformedRequest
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
	names, err := metadata.NewForConfig(base)
	if err != nil {
		return nil, errDependencyUnavailable
	}
	store, err := newStore(admin, names, configuration)
	if err != nil {
		return nil, err
	}
	return &Service{configuration: configuration, admin: admin, base: base, store: store}, nil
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
	reviewed := review.Status.User
	manager := Manager{Username: reviewed.Username, UID: reviewed.UID, Groups: reviewed.Groups, Extra: make(map[string]authorizationv1.ExtraValue, len(reviewed.Extra))}
	for key, values := range reviewed.Extra {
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
// identity, whether it may create credential.giantswarm.io operations in namespace. The review
// names no resource: as for any Kubernetes create, RBAC resourceNames cannot scope it. The answer
// is decided as the API server decides a webhook authorizer's: Allow stands with an evaluation
// error, anything else refuses.
func (s *Service) authorizeManager(ctx context.Context, manager Manager, namespace string) error {
	review, err := s.admin.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User: manager.Username, UID: manager.UID, Groups: manager.Groups, Extra: manager.Extra,
			ResourceAttributes: &authorizationv1.ResourceAttributes{Namespace: namespace, Verb: "create", Group: credentialGroup, Version: credentialVersion, Resource: "operations"},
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
	if !strings.HasPrefix(request.requestedName(), s.configuration.SecretNamePrefix) {
		return nil, errSecretNameOutsidePrefix
	}
	if err := s.authorizeManager(ctx, manager, request.Namespace); err != nil {
		return nil, err
	}
	operation := &Operation{Create: request, ID: identifier(s.configuration.IdentifierKey, manager, request), SecretName: secretName(request), Manager: manager.Username, ManagerUID: manager.UID, ManagerGroups: manager.Groups, ManagerExtra: manager.Extra, ExpiresAt: time.Now().Add(lifetime), State: pending, Confirmation: digest(request)}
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

// status names the Secret only once the operation is complete, so a manager cannot reference a
// new credential before the person saved it. It never carries the file.
func (s *Service) status(operation *Operation) *Status {
	now := time.Now()
	status := &Status{ID: operation.ID, Mode: operation.Mode, ExpiresAt: operation.ExpiresAt, URL: s.configuration.Origin + browserPrefix + "/" + operation.ID, Conditions: operation.conditions(now)}
	if operation.stateAt(now) == complete {
		status.Name = operation.name()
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
	if err := s.authorizeManager(ctx, manager, operation.Namespace); err != nil {
		return operation, err
	}
	s.settle(ctx, operation)
	return operation, nil
}

// settle decides a write that outlived its save, after a restart or a lost answer. A write with
// its receipt finishes without writing again. A commit write without one goes back to pending: its
// record holds the file only with the receipt, so nothing was handed out. An apply write without
// one stays uncertain. A failed put leaves it saving for the next read to decide.
func (s *Service) settle(ctx context.Context, operation *Operation) {
	if !operation.abandoned(time.Now()) {
		return
	}
	switch {
	case operation.recoverable():
		_, _ = s.finish(ctx, operation.Person, operation)
	case operation.Mode == modeCommit:
		operation.release()
		if s.store.put(ctx, operation) == nil {
			logAudit(eventFor(operation, operation.Person, outcomeRefused), "file not stored by the abandoned attempt")
		}
	}
}

// ManagerStatus is the operation's status for the manager that opened it. A complete commit
// operation's status carries the encrypted file, as often as the manager asks until the record
// expires; no other answer does.
func (s *Service) ManagerStatus(ctx context.Context, manager Manager, id string) (*Status, error) {
	operation, err := s.managed(ctx, manager, id)
	if err != nil {
		if operation != nil {
			s.refuseManaged(manager, operation, err)
		}
		return nil, err
	}
	status := s.status(operation)
	if operation.State == complete && operation.Mode == modeCommit {
		status.File = operation.File
	}
	return status, nil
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
	changed, err := operation.cancel(cancelledByManager, time.Now())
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
	if err := s.authorizeManager(ctx, Manager{Username: operation.Manager, UID: operation.ManagerUID, Groups: operation.ManagerGroups, Extra: operation.ManagerExtra}, operation.Namespace); err != nil {
		if errors.Is(err, errManagerRefused) {
			return nil, refused(errOperationGone, "manager no longer allowed in the namespace")
		}
		return nil, err
	}
	s.settle(ctx, operation)
	return operation, nil
}

func (s *Service) Confirmation(ctx context.Context, person Person, info user.Info, id string) (*Confirmation, error) {
	operation, err := s.owned(ctx, person, id)
	var confirmation *Confirmation
	if err == nil {
		confirmation, err = s.prepareConfirmation(ctx, info, operation)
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

func (s *Service) prepareConfirmation(ctx context.Context, info user.Info, operation *Operation) (*Confirmation, error) {
	if operation.State == pending {
		write, err := s.writer(info, operation)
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
	shown.Name = operation.name()
	return &Confirmation{Create: shown, ID: operation.ID, Version: operation.Version, Manager: operation.Manager, Installation: s.configuration.Installation, Conditions: operation.conditions(time.Now()), ExpiresAt: operation.ExpiresAt, Confirmation: operation.Confirmation}, nil
}

// Cancel ends a pending operation as its person and returns its conditions.
func (s *Service) Cancel(ctx context.Context, person Person, id, version string) ([]Condition, error) {
	operation, err := s.owned(ctx, person, id)
	if err == nil {
		err = s.cancel(ctx, person, operation, version)
	}
	if err != nil {
		s.refuse(ctx, operation, id, person, stepCancel, err)
		return nil, err
	}
	return operation.conditions(time.Now()), nil
}

func (s *Service) cancel(ctx context.Context, person Person, operation *Operation, version string) error {
	if version == "" || operation.Version != version || operation.State != pending {
		return errOperationChanged
	}
	_, _ = operation.cancel(cancelledByPerson, time.Now())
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

func (s *Service) Save(ctx context.Context, person Person, info user.Info, id string, request Save) (*Status, error) {
	ctx, cancel := context.WithTimeout(ctx, saveBudget)
	defer cancel()
	operation, err := s.owned(ctx, person, id)
	var status *Status
	if err == nil {
		status, err = s.save(ctx, person, info, operation, request)
	}
	if operation != nil && operation.Mode == modeCommit && errors.Is(err, errOutcomeUncertain) {
		err = refused(errDependencyUnavailable, reasonOf(err))
	}
	if err != nil && !errors.Is(err, errOutcomeUncertain) {
		s.refuse(ctx, operation, id, person, stepSave, err)
	}
	return status, err
}

// save writes at most once per claim: the attempt follows the version-checked claim, so
// concurrent or repeated saves cannot write again, and the completion is logged once it is stored.
func (s *Service) save(ctx context.Context, person Person, info user.Info, operation *Operation, request Save) (*Status, error) {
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
	data, err := fieldValues(operation.Fields, request.Values)
	if err != nil {
		return nil, err
	}
	write, err := s.writer(info, operation)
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
	recordCtx, cancelRecord := context.WithTimeout(context.WithoutCancel(ctx), saveBudget)
	defer cancelRecord()
	operation.startSave(time.Now())
	if err := s.store.put(ctx, operation); err != nil {
		return nil, err
	}
	logEvent(operation, person, outcomeAttempt)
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
	writeCtx, cancelWrite := context.WithTimeout(recordCtx, writeBudget)
	defer cancelWrite()
	receipt, err := write.write(writeCtx, data)
	if err != nil {
		if !errors.Is(err, errOutcomeUncertain) {
			return release(err)
		}
		operation.markUncertain()
		_ = s.store.put(recordCtx, operation)
		logEvent(operation, person, outcomeUncertain)
		return nil, errOutcomeUncertain
	}
	operation.receipt(receipt)
	if err := s.store.put(recordCtx, operation); err != nil {
		return nil, errOutcomeUncertain
	}
	return s.finish(recordCtx, person, operation)
}

// finish completes a write whose receipt is stored, also after a restart, without writing the
// Secret again, and logs the outcome once the completion is stored.
func (s *Service) finish(ctx context.Context, person Person, operation *Operation) (*Status, error) {
	operation.complete(time.Now())
	if err := s.store.put(ctx, operation); err != nil {
		return nil, errOutcomeUncertain
	}
	logEvent(operation, person, outcomeComplete)
	return s.status(operation), nil
}
