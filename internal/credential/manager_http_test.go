package credential

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/giantswarm/credential-api/destinations"
)

func TestManagerHTTPAuthorizationRequiresOneBearerCredential(t *testing.T) {
	token := managerToken(t, 10*time.Minute)
	for name, test := range map[string]struct {
		headers []string
		valid   bool
	}{
		"canonical scheme":     {headers: []string{"Bearer " + token}, valid: true},
		"lowercase scheme":     {headers: []string{"bearer " + token}, valid: true},
		"mixed case scheme":    {headers: []string{"bEaReR " + token}, valid: true},
		"multiple spaces":      {headers: []string{"Bearer   " + token}, valid: true},
		"no header":            {},
		"no scheme":            {headers: []string{token}},
		"no token":             {headers: []string{"Bearer "}},
		"another scheme":       {headers: []string{"Basic " + token}},
		"duplicate headers":    {headers: []string{"Bearer " + token, "Bearer " + token}},
		"combined credentials": {headers: []string{"Bearer " + token + ",Bearer " + token}},
	} {
		t.Run(name, func(t *testing.T) {
			client := fake.NewClientset()
			var reviews int
			client.PrependReactor("create", "tokenreviews", func(action clienttesting.Action) (bool, runtime.Object, error) {
				reviews++
				require.Equal(t, token, action.(clienttesting.CreateAction).GetObject().(*authenticationv1.TokenReview).Spec.Token)
				return true, &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: true, Audiences: []string{"credential-api"}, User: testManagerUser}}, nil
			})
			browser := &Browser{service: &Service{admin: client, configuration: Config{Audience: "credential-api"}, store: &Store{maps: client.CoreV1().ConfigMaps("credentials")}}}
			mux := http.NewServeMux()
			browser.API(mux)
			request := httptest.NewRequest(http.MethodGet, "/v1/operations/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", nil)
			for _, header := range test.headers {
				request.Header.Add("Authorization", header)
			}
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, request)
			if test.valid {
				require.Equal(t, http.StatusNotFound, response.Code, "authenticated, with no matching operation")
				require.Equal(t, 1, reviews)
			} else {
				require.Equal(t, http.StatusUnauthorized, response.Code)
				require.Equal(t, `Bearer realm="credential-api"`, response.Header().Get("WWW-Authenticate"), "a request without a usable token gets the scheme only")
				require.Zero(t, reviews, "malformed credentials never reach TokenReview")
			}
		})
	}
}

// managerHTTP serves the manager API of a service on client, with tenant served and its
// destination list created unless the test removes them.
func managerHTTP(t *testing.T, client *fake.Clientset) *http.ServeMux {
	t.Helper()
	namespaces, err := newServedNamespaces(testSelector)
	require.NoError(t, err)
	service := &Service{admin: client, namespaces: namespaces, configuration: Config{Audience: "credential-api", Namespace: "credentials", IdentifierKey: []byte(strings.Repeat("k", 32))}, store: &Store{maps: client.CoreV1().ConfigMaps("credentials"), capacity: 8}}
	service.lists = &lists{service: service}
	mux := http.NewServeMux()
	(&Browser{service: service}).API(mux)
	return mux
}

func managerClient(t *testing.T, review authenticationv1.TokenReviewStatus, reviewErr error, access authorizationv1.SubjectAccessReviewStatus, objects ...runtime.Object) *fake.Clientset {
	t.Helper()
	client := fake.NewClientset(objects...)
	client.PrependReactor("create", "tokenreviews", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, &authenticationv1.TokenReview{Status: review}, reviewErr
	})
	client.PrependReactor("create", "subjectaccessreviews", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, &authorizationv1.SubjectAccessReview{Status: access}, nil
	})
	return client
}

func servedTenant() []runtime.Object {
	return []runtime.Object{testNamespace("tenant", "tenant-uid", map[string]string{testServedLabel: "true"}), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: destinations.ConfigMapName, Namespace: "tenant"}}}
}

func openOverHTTP(t *testing.T, mux *http.ServeMux, token string, request Create) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	body, err := json.Marshal(request) // #nosec G117 -- The secret field is the Secret's name, not a value.
	require.NoError(t, err)
	call := httptest.NewRequest(http.MethodPost, "/v1/operations", bytes.NewReader(body))
	call.Header.Set("Content-Type", "application/json")
	if token != "" {
		call.Header.Set("Authorization", "Bearer "+token)
	}
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, call)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &decoded), response.Body.String())
	return response, decoded
}

func TestManagerHTTPAnswersAnUnauthenticatedManagerWithABearerChallenge(t *testing.T) {
	authenticated := authenticationv1.TokenReviewStatus{Authenticated: true, Audiences: []string{"credential-api"}, User: testManagerUser}
	allowed := authorizationv1.SubjectAccessReviewStatus{Allowed: true}
	for name, test := range map[string]struct {
		lifetime  time.Duration
		review    authenticationv1.TokenReviewStatus
		reviewErr error
		access    authorizationv1.SubjectAccessReviewStatus
		status    int
		challenge string
	}{
		"no token":                {status: http.StatusUnauthorized, challenge: `Bearer realm="credential-api"`},
		"a token not accepted":    {review: authenticationv1.TokenReviewStatus{Audiences: []string{"credential-api"}}, status: http.StatusUnauthorized, challenge: `Bearer realm="credential-api", error="invalid_token"`},
		"another audience":        {review: authenticationv1.TokenReviewStatus{Authenticated: true, Audiences: []string{"other"}, User: testManagerUser}, status: http.StatusUnauthorized, challenge: `Bearer realm="credential-api", error="invalid_token"`},
		"a person's token":        {review: authenticationv1.TokenReviewStatus{Authenticated: true, Audiences: []string{"credential-api"}, User: authenticationv1.UserInfo{Username: "alice", UID: "alice-uid"}}, status: http.StatusUnauthorized, challenge: `Bearer realm="credential-api", error="invalid_token"`},
		"a token above one hour":  {lifetime: 2 * time.Hour, review: authenticated, status: http.StatusUnauthorized, challenge: `Bearer realm="credential-api", error="invalid_token"`},
		"a failed token review":   {reviewErr: apierrors.NewServiceUnavailable("authentication unavailable"), status: http.StatusServiceUnavailable},
		"an access review denial": {review: authenticated, access: authorizationv1.SubjectAccessReviewStatus{Denied: true}, status: http.StatusForbidden},
		"an allowed manager":      {review: authenticated, access: allowed, status: http.StatusCreated},
	} {
		t.Run(name, func(t *testing.T) {
			token := ""
			if name != "no token" {
				lifetime := test.lifetime
				if lifetime == 0 {
					lifetime = 10 * time.Minute
				}
				token = managerToken(t, lifetime)
			}
			mux := managerHTTP(t, managerClient(t, test.review, test.reviewErr, test.access, servedTenant()...))
			response, body := openOverHTTP(t, mux, token, validRequest())
			require.Equal(t, test.status, response.Code, body)
			require.Equal(t, test.challenge, response.Header().Get("WWW-Authenticate"), "only an unauthenticated manager is challenged")
			if test.status >= http.StatusBadRequest {
				require.Equal(t, "application/problem+json", response.Header().Get("Content-Type"))
				require.InDelta(t, test.status, body["status"], 0)
				require.Equal(t, http.StatusText(test.status), body["title"])
			}
		})
	}
}

func TestOpenAnswersCreatedThenTheExistingOperation(t *testing.T) {
	mux := managerHTTP(t, managerClient(t, authenticationv1.TokenReviewStatus{Authenticated: true, Audiences: []string{"credential-api"}, User: testManagerUser}, nil, authorizationv1.SubjectAccessReviewStatus{Allowed: true}, servedTenant()...))
	token := managerToken(t, 10*time.Minute)
	first, opened := openOverHTTP(t, mux, token, validRequest())
	require.Equal(t, http.StatusCreated, first.Code, opened)
	id, _ := opened["id"].(string)
	require.Len(t, id, 48)
	require.Equal(t, "/v1/operations/"+id, first.Header().Get("Location"))
	again, replayed := openOverHTTP(t, mux, token, validRequest())
	require.Equal(t, http.StatusOK, again.Code, "a replay returns the existing operation")
	require.Equal(t, id, replayed["id"])
	require.Equal(t, "/v1/operations/"+id, again.Header().Get("Location"))
	changed := validRequest()
	changed.Description = "other"
	conflict, _ := openOverHTTP(t, mux, token, changed)
	require.Equal(t, http.StatusConflict, conflict.Code, "other metadata under the same request is refused")
	require.Empty(t, conflict.Header().Get("Location"))
}

func TestOpenRefusesANamespaceItDoesNotServeWithItsProblemType(t *testing.T) {
	terminating := testNamespace("tenant", "tenant-uid", map[string]string{testServedLabel: "true"})
	terminating.DeletionTimestamp = &metav1.Time{Time: time.Now()}
	terminating.Finalizers = []string{"kubernetes"}
	list := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: destinations.ConfigMapName, Namespace: "tenant"}}
	for name, objects := range map[string][]runtime.Object{
		"not selected":  {testNamespace("tenant", "tenant-uid", map[string]string{testServedLabel: "false"}), list},
		"missing":       nil,
		"being deleted": {terminating, list},
	} {
		t.Run(name, func(t *testing.T) {
			mux := managerHTTP(t, managerClient(t, authenticationv1.TokenReviewStatus{Authenticated: true, Audiences: []string{"credential-api"}, User: testManagerUser}, nil, authorizationv1.SubjectAccessReviewStatus{Allowed: true}, objects...))
			response, body := openOverHTTP(t, mux, managerToken(t, 10*time.Minute), validRequest())
			require.Equal(t, http.StatusForbidden, response.Code, body)
			require.Equal(t, "application/problem+json", response.Header().Get("Content-Type"))
			require.Equal(t, namespaceNotServedType, body["type"])
			require.Equal(t, "Namespace not served", body["title"])
		})
	}
}

func TestOpenRefusesANamespaceWithoutItsListWithItsProblemType(t *testing.T) {
	mux := managerHTTP(t, managerClient(t, authenticationv1.TokenReviewStatus{Authenticated: true, Audiences: []string{"credential-api"}, User: testManagerUser}, nil, authorizationv1.SubjectAccessReviewStatus{Allowed: true}, testNamespace("tenant", "tenant-uid", map[string]string{testServedLabel: "true"})))
	response, body := openOverHTTP(t, mux, managerToken(t, 10*time.Minute), validRequest())
	require.Equal(t, http.StatusConflict, response.Code, body)
	require.Equal(t, destinationListMissingType, body["type"])
	require.Equal(t, "Destination list missing", body["title"])
}
