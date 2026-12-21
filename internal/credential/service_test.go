package credential

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"k8s.io/client-go/rest"

	"github.com/stretchr/testify/require"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
)

func managerToken(t *testing.T, lifetime time.Duration) string {
	t.Helper()
	claims, err := json.Marshal(map[string]int64{"iat": time.Now().Unix(), "exp": time.Now().Add(lifetime).Unix()})
	require.NoError(t, err)
	return "synthetic." + base64.RawURLEncoding.EncodeToString(claims) + ".signature"
}

var testManagerUser = authenticationv1.UserInfo{
	Username: managerIdentity, UID: "manager-uid", Groups: []string{"system:serviceaccounts", "system:authenticated"},
	Extra: map[string]authenticationv1.ExtraValue{"authentication.kubernetes.io/pod-name": {"model-manager"}},
}

func TestAuthenticateManagerEstablishesTheVerifiedSubjectOnly(t *testing.T) {
	for _, test := range []struct {
		name          string
		lifetime      time.Duration
		authenticated bool
		audiences     []string
		allowed       bool
		user          *authenticationv1.UserInfo
	}{
		{name: "authenticated", lifetime: 10 * time.Minute, authenticated: true, audiences: []string{"credential-api"}, allowed: true},
		{name: "not authenticated", lifetime: 10 * time.Minute, audiences: []string{"credential-api"}},
		{name: "another audience", lifetime: 10 * time.Minute, authenticated: true, audiences: []string{"other"}},
		{name: "longer than an hour", lifetime: 2 * time.Hour, authenticated: true, audiences: []string{"credential-api"}},
		{name: "a person is not a manager", lifetime: 10 * time.Minute, authenticated: true, audiences: []string{"credential-api"}, user: &authenticationv1.UserInfo{Username: "alice", UID: "alice-uid"}},
		{name: "a malformed ServiceAccount", lifetime: 10 * time.Minute, authenticated: true, audiences: []string{"credential-api"}, user: &authenticationv1.UserInfo{Username: "system:serviceaccount:managers:invalid:name", UID: "manager-uid"}},
		{name: "no ServiceAccount UID", lifetime: 10 * time.Minute, authenticated: true, audiences: []string{"credential-api"}, user: &authenticationv1.UserInfo{Username: managerIdentity}},
	} {
		t.Run(test.name, func(t *testing.T) {
			token := managerToken(t, test.lifetime)
			client := fake.NewClientset()
			user := testManagerUser
			if test.user != nil {
				user = *test.user
			}
			client.PrependReactor("create", "tokenreviews", func(action clienttesting.Action) (bool, runtime.Object, error) {
				review := action.(clienttesting.CreateAction).GetObject().(*authenticationv1.TokenReview)
				require.Equal(t, token, review.Spec.Token)
				require.Equal(t, []string{"credential-api"}, review.Spec.Audiences)
				return true, &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: test.authenticated, Audiences: test.audiences, User: user}}, nil
			})
			client.PrependReactor("create", "subjectaccessreviews", func(clienttesting.Action) (bool, runtime.Object, error) {
				t.Error("authentication makes no access review: RBAC decides per namespace")
				return true, nil, nil
			})
			service := &Service{admin: client, configuration: Config{Audience: "credential-api", Namespace: "credentials"}}
			manager, err := service.AuthenticateManager(t.Context(), token)
			if !test.allowed {
				require.ErrorIs(t, err, errManagerUnauthenticated)
				require.NotErrorIs(t, err, errManagerRefused, "an unauthenticated manager is not an authorization refusal")
				require.Empty(t, manager.Username)
				return
			}
			require.NoError(t, err)
			require.Equal(t, Manager{Username: managerIdentity, UID: "manager-uid", Groups: testManagerUser.Groups, Extra: map[string]authorizationv1.ExtraValue{"authentication.kubernetes.io/pod-name": {"model-manager"}}}, manager)
		})
	}
}

func TestAuthenticateManagerAnswersAFailedTokenReviewAsUnavailable(t *testing.T) {
	client := fake.NewClientset()
	client.PrependReactor("create", "tokenreviews", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewServiceUnavailable("authentication unavailable")
	})
	service := &Service{admin: client, configuration: Config{Audience: "credential-api", Namespace: "credentials"}}
	_, err := service.AuthenticateManager(t.Context(), managerToken(t, 10*time.Minute))
	require.ErrorIs(t, err, errDependencyUnavailable)
	require.NotErrorIs(t, err, errManagerUnauthenticated)
	_, err = service.AuthenticateManager(t.Context(), "")
	require.ErrorIs(t, err, errManagerUnauthenticated, "no token needs no review")
}

func TestAuthorizeManagerReviewsTheTargetNamespaceAndSecret(t *testing.T) {
	manager := Manager{Username: managerIdentity, UID: "manager-uid", Groups: testManagerUser.Groups, Extra: map[string]authorizationv1.ExtraValue{"authentication.kubernetes.io/pod-name": {"model-manager"}}}
	for _, test := range []struct {
		name        string
		status      authorizationv1.SubjectAccessReviewStatus
		reviewError error
		refused     error
	}{
		{name: "allowed", status: authorizationv1.SubjectAccessReviewStatus{Allowed: true}},
		{name: "denied", status: authorizationv1.SubjectAccessReviewStatus{Denied: true}, refused: errManagerRefused},
		{name: "no decision", refused: errManagerRefused},
		{name: "contradictory", status: authorizationv1.SubjectAccessReviewStatus{Allowed: true, Denied: true}, refused: errManagerRefused},
		{name: "allowed with an evaluation error", status: authorizationv1.SubjectAccessReviewStatus{Allowed: true, EvaluationError: "one authorizer unavailable"}},
		{name: "denied with an evaluation error", status: authorizationv1.SubjectAccessReviewStatus{Denied: true, EvaluationError: "unavailable"}, refused: errManagerRefused},
		{name: "no decision with an evaluation error", status: authorizationv1.SubjectAccessReviewStatus{EvaluationError: "unavailable"}, refused: errManagerRefused},
		{name: "API error", reviewError: apierrors.NewServiceUnavailable("authorization unavailable"), refused: errDependencyUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := fake.NewClientset()
			reviews := 0
			client.PrependReactor("create", "subjectaccessreviews", func(action clienttesting.Action) (bool, runtime.Object, error) {
				reviews++
				review := action.(clienttesting.CreateAction).GetObject().(*authorizationv1.SubjectAccessReview)
				require.Equal(t, manager.Username, review.Spec.User)
				require.Equal(t, manager.UID, review.Spec.UID)
				require.Equal(t, manager.Groups, review.Spec.Groups)
				require.Equal(t, authorizationv1.ExtraValue{"model-manager"}, review.Spec.Extra["authentication.kubernetes.io/pod-name"])
				require.Equal(t, &authorizationv1.ResourceAttributes{Namespace: "tenant", Verb: "create", Group: "credential.giantswarm.io", Version: "v1", Resource: "operations"}, review.Spec.ResourceAttributes, "the target namespace, not credential-api's own, and no resource name, as for any create")
				return true, &authorizationv1.SubjectAccessReview{Status: test.status}, test.reviewError
			})
			service := &Service{admin: client, configuration: Config{Audience: "credential-api", Namespace: "credentials"}}
			err := service.authorizeManager(t.Context(), manager, "tenant")
			if test.refused == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, test.refused)
			}
			require.Equal(t, 1, reviews)
		})
	}
}

func TestNewRefusesCommitRecipientsThatAreNotAgeKeys(t *testing.T) {
	key := commitIdentity(t)
	hybridKey, err := age.GenerateHybridIdentity()
	require.NoError(t, err)
	configuration := Config{Installation: "test", Origin: "https://credentials.example.test", Namespace: "credentials", Audience: "credential-api", Capacity: 1, IdentifierKey: []byte(strings.Repeat("k", 32)), SecretNamePrefix: chartSecretNamePrefix}
	for name, test := range map[string]struct {
		recipients []string
		valid      bool
	}{
		"none":                    {valid: true},
		"an X25519 age key":       {recipients: []string{key.Recipient().String()}, valid: true},
		"a hybrid age key":        {recipients: []string{hybridKey.Recipient().String()}},
		"mixed X25519 and hybrid": {recipients: []string{key.Recipient().String(), hybridKey.Recipient().String()}},
		"not an age key":          {recipients: []string{"ssh-ed25519 AAAA"}},
		"an age private key":      {recipients: []string{key.String()}},
		"an empty entry":          {recipients: []string{""}},
	} {
		t.Run(name, func(t *testing.T) {
			configuration.CommitRecipients = test.recipients
			_, err := New(configuration, &rest.Config{Host: "https://kubernetes.example.test"})
			if test.valid {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, errMalformedRequest)
			}
		})
	}
}

func TestNewTakesASecretNamePrefixAGenerateNameKeepsWhole(t *testing.T) {
	configuration := Config{Installation: "test", Origin: "https://credentials.example.test", Namespace: "credentials", Audience: "credential-api", Capacity: 1, IdentifierKey: []byte(strings.Repeat("k", 32))}
	for name, test := range map[string]struct {
		prefix string
		valid  bool
	}{
		"the chart's default":           {prefix: chartSecretNamePrefix, valid: true},
		"a custom prefix":               {prefix: "acme-", valid: true},
		"without a separator":           {prefix: "credential", valid: true},
		"ending with a dot":             {prefix: "tenant.credential."},
		"58 characters":                 {prefix: strings.Repeat("a", 57) + "-", valid: true},
		"empty":                         {},
		"longer than the cut":           {prefix: strings.Repeat("a", 58) + "-"},
		"uppercase":                     {prefix: "Tenant-credential-"},
		"starting with a separator":     {prefix: "-credential-"},
		"a character no name may carry": {prefix: "tenant_credential-"},
	} {
		t.Run(name, func(t *testing.T) {
			configuration.SecretNamePrefix = test.prefix
			_, err := New(configuration, &rest.Config{Host: "https://kubernetes.example.test"})
			if test.valid {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, errMalformedRequest)
			}
		})
	}
}
