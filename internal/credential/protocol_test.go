package credential

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/alicebob/miniredis/v2"
	"github.com/giantswarm/mcp-oauth/security"
	sharedk8s "github.com/giantswarm/mcp-toolkit/k8s"
	jose "github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/giantswarm/credential-api/destinations"
)

const managerIdentity = "system:serviceaccount:managers:models"

const sentinel = "synthetic-SENTINEL-39473-secret-value"

type identityProvider struct {
	server  *httptest.Server
	signer  jose.Signer
	public  jose.JSONWebKey
	mu      sync.Mutex
	subject string
	codes   map[string]url.Values
}

func newIdentityProvider(t *testing.T) *identityProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "test-key"))
	require.NoError(t, err)
	provider := &identityProvider{signer: signer, public: jose.JSONWebKey{Key: &key.PublicKey, KeyID: "test-key", Algorithm: "RS256", Use: "sig"}, subject: "alice", codes: map[string]url.Values{}}
	provider.server = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(writer).Encode(map[string]any{"issuer": provider.server.URL, "authorization_endpoint": provider.server.URL + "/authorize", "token_endpoint": provider.server.URL + "/token", "jwks_uri": provider.server.URL + "/keys", "userinfo_endpoint": provider.server.URL + "/userinfo", "response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/keys":
			_ = json.NewEncoder(writer).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{provider.public}})
		case "/authorize":
			parameters := request.URL.Query()
			if parameters.Get("code_challenge_method") != "S256" || parameters.Get("code_challenge") == "" || parameters.Get("nonce") == "" {
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			code := randomToken()
			provider.mu.Lock()
			parameters.Set("subject", provider.subject)
			provider.codes[code] = parameters
			provider.mu.Unlock()
			location := parameters.Get("redirect_uri") + "?code=" + code + "&state=" + url.QueryEscape(parameters.Get("state"))
			writer.Header().Set("Location", location)
			writer.WriteHeader(http.StatusFound)
		case "/token":
			if request.ParseForm() != nil {
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			provider.mu.Lock()
			parameters, ok := provider.codes[request.Form.Get("code")]
			delete(provider.codes, request.Form.Get("code"))
			provider.mu.Unlock()
			sum := sha256.Sum256([]byte(request.Form.Get("code_verifier")))
			if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != parameters.Get("code_challenge") || request.Form.Get("redirect_uri") != parameters.Get("redirect_uri") {
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			encoded := provider.token(t, parameters.Get("subject"), parameters.Get("nonce"))
			_ = json.NewEncoder(writer).Encode(map[string]any{"access_token": "synthetic-access", "token_type": "Bearer", "expires_in": 600, "id_token": encoded})
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(provider.server.Close)
	return provider
}

func (p *identityProvider) token(t *testing.T, subject, nonce string) string {
	t.Helper()
	encoded, err := josejwt.Signed(p.signer).Claims(map[string]any{"iss": p.server.URL, "sub": subject, "aud": []string{"credential-api", "kubernetes"}, "azp": "credential-api", "iat": time.Now().Unix(), "exp": time.Now().Add(10 * time.Minute).Unix(), "nonce": nonce}).Serialize()
	require.NoError(t, err)
	return encoded
}

type protocolFixture struct {
	service      *Service
	browser      *Browser
	admin        kubernetes.Interface
	base         *rest.Config
	idp          *identityProvider
	standalone   *httptest.Server
	managerToken string
	modelManager Manager
	commitKey    *age.X25519Identity
	foreignKey   *age.X25519Identity
	otherToken   string
	redis        *miniredis.Miniredis
	rootCAs      *x509.CertPool
	requestsMu   sync.Mutex
	requests     []string
}

// protocolSetup starts the fixture: the namespace tenant is served, has its destination list, lets
// alice and admin write Secrets and both managers open operations; configure changes the
// service's configuration.
func protocolSetup(t *testing.T, configure ...func(*Config)) *protocolFixture {
	t.Helper()
	if testing.Short() || os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("requires KUBEBUILDER_ASSETS and real API server")
	}
	f := &protocolFixture{idp: newIdentityProvider(t)}
	certificateFile := filepath.Join(t.TempDir(), "issuer-ca.pem")
	require.NoError(t, os.WriteFile(certificateFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.idp.server.Certificate().Raw}), 0600))
	environment := &envtest.Environment{}
	environment.ControlPlane.GetAPIServer().Configure().Set("advertise-address", "192.0.2.1").Set("api-audiences", "kubernetes").Set("oidc-issuer-url", f.idp.server.URL).Set("oidc-client-id", "kubernetes").Set("oidc-ca-file", certificateFile).Set("oidc-username-claim", "sub").Set("oidc-username-prefix", "oidc:")
	base, err := environment.Start()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, environment.Stop()) })
	f.base = rest.CopyConfig(base)
	f.base.WrapTransport = func(next http.RoundTripper) http.RoundTripper {
		return transportFunc(func(request *http.Request) (*http.Response, error) {
			f.requestsMu.Lock()
			f.requests = append(f.requests, request.Method+" "+request.URL.Path)
			f.requestsMu.Unlock()
			return next.RoundTrip(request)
		})
	}
	f.admin, err = kubernetes.NewForConfig(base)
	require.NoError(t, err)
	for name, labels := range map[string]map[string]string{"agent-platform-credential-api": nil, "managers": nil} {
		_, err := f.admin.CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}, metav1.CreateOptions{})
		require.NoError(t, err)
	}
	for name, rule := range map[string]rbacv1.PolicyRule{
		managerRole: {APIGroups: []string{"credential.giantswarm.io"}, Resources: []string{"operations"}, Verbs: []string{"create"}},
		viewerRole:  {APIGroups: []string{"credential.giantswarm.io"}, Resources: []string{"credentials"}, Verbs: []string{"list"}},
	} {
		_, err = f.admin.RbacV1().ClusterRoles().Create(t.Context(), &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name}, Rules: []rbacv1.PolicyRule{rule}}, metav1.CreateOptions{})
		require.NoError(t, err)
	}
	f.servedNamespace(t, "tenant", true, "models", "connectors")
	f.managerToken = f.manager(t, "models", "credential-api")
	f.otherToken = f.manager(t, "connectors", "credential-api")
	f.standalone = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		f.browser.Handler().ServeHTTP(writer, request)
	}))
	t.Cleanup(f.standalone.Close)
	f.commitKey = commitIdentity(t)
	f.foreignKey = commitIdentity(t)
	configuration := Config{CommitRecipients: []string{f.commitKey.Recipient().String()}, Installation: "protocol-test", Origin: f.standalone.URL, Namespace: "agent-platform-credential-api", Audience: "credential-api", NamespaceSelector: testSelector, Capacity: 256, AuditCapacity: 2000, AuditRetention: 720 * time.Hour, IdentifierKey: []byte(strings.Repeat("k", 32))}
	for _, change := range configure {
		change(&configuration)
	}
	f.service, err = New(configuration, f.base)
	require.NoError(t, err)
	f.service.users, err = sharedk8s.NewUserClients(f.base, f.base.WrapTransport)
	require.NoError(t, err)
	f.redis = miniredis.RunT(t)
	key, err := security.GenerateKey()
	require.NoError(t, err)
	f.rootCAs = x509.NewCertPool()
	f.rootCAs.AddCert(f.idp.server.Certificate())
	f.browser, err = NewBrowser(f.service, BrowserConfig{Issuer: f.idp.server.URL, ClientID: "credential-api", ClientSecret: "synthetic-client-secret", KubernetesAudience: "kubernetes", ValkeyURL: "redis://" + f.redis.Addr(), EncryptionKey: key, RootCAs: f.rootCAs, SignInRate: 1000, SignInBurst: 1000})
	require.NoError(t, err)
	t.Cleanup(f.browser.Close)
	watching, stopWatching := context.WithCancel(t.Context())
	t.Cleanup(stopWatching)
	go f.service.Run(watching, time.Hour)
	require.Eventually(t, f.service.store.operations.HasSynced, 10*time.Second, 50*time.Millisecond)
	require.Eventually(t, func() bool { _, err := f.service.AuthenticateManager(t.Context(), f.managerToken); return err == nil }, 10*time.Second, 50*time.Millisecond)
	f.modelManager, err = f.service.AuthenticateManager(t.Context(), f.managerToken)
	require.NoError(t, err)
	f.installAdmission(t)
	return f
}

const (
	managerRole = "test-credential-manager"
	viewerRole  = "test-credential-viewer"
)

// servedNamespace creates a namespace the fixture's selector selects, where alice and admin may
// write Secrets, the named managers (ServiceAccounts in managers) may open operations through a
// RoleBinding of the manager role, and, with list, the platform created the destination list.
func (f *protocolFixture) servedNamespace(t *testing.T, name string, list bool, managers ...string) {
	t.Helper()
	_, err := f.admin.CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{testServedLabel: "true"}}}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = f.admin.RbacV1().Roles(name).Create(t.Context(), &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "credential-writer"}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"create", "update"}}}}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = f.admin.RbacV1().RoleBindings(name).Create(t.Context(), &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "credential-writer"}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "credential-writer"}, Subjects: []rbacv1.Subject{{Kind: "User", APIGroup: rbacv1.GroupName, Name: "oidc:alice"}, {Kind: "User", APIGroup: rbacv1.GroupName, Name: "oidc:admin"}}}, metav1.CreateOptions{})
	require.NoError(t, err)
	if len(managers) > 0 {
		f.bindManagers(t, name, managers...)
	}
	if list {
		f.createList(t, name)
	}
}

// bindManagers lets the managers' ServiceAccounts open operations in namespace.
func (f *protocolFixture) bindManagers(t *testing.T, namespace string, managers ...string) {
	t.Helper()
	subjects := make([]rbacv1.Subject, 0, len(managers))
	for _, manager := range managers {
		subjects = append(subjects, rbacv1.Subject{Kind: "ServiceAccount", Name: manager, Namespace: "managers"})
	}
	_, err := f.admin.RbacV1().RoleBindings(namespace).Create(t.Context(), &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "credential-managers"}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: managerRole}, Subjects: subjects}, metav1.CreateOptions{})
	require.NoError(t, err)
}

// createList creates namespace's destination list, as the platform does.
func (f *protocolFixture) createList(t *testing.T, namespace string) {
	t.Helper()
	_, err := f.admin.CoreV1().ConfigMaps(namespace).Create(t.Context(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: destinations.ConfigMapName}}, metav1.CreateOptions{})
	require.NoError(t, err)
}

func (f *protocolFixture) installAdmission(t *testing.T) {
	t.Helper()
	fail := admissionv1.Fail
	_, err := f.admin.AdmissionregistrationV1().ValidatingAdmissionPolicies().Create(t.Context(), &admissionv1.ValidatingAdmissionPolicy{ObjectMeta: metav1.ObjectMeta{Name: "credential-contract"}, Spec: admissionv1.ValidatingAdmissionPolicySpec{FailurePolicy: &fail, MatchConstraints: &admissionv1.MatchResources{ResourceRules: []admissionv1.NamedRuleWithOperations{{RuleWithOperations: admissionv1.RuleWithOperations{Operations: []admissionv1.OperationType{admissionv1.Create, admissionv1.Update}, Rule: admissionv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"secrets"}}}}}}, Validations: []admissionv1.Validation{{Expression: "request.namespace != 'tenant' || (object.type == 'Opaque' && object.metadata.name.startsWith('tenant-credential-'))", Message: "credential contract refused"}}}}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = f.admin.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(t.Context(), &admissionv1.ValidatingAdmissionPolicyBinding{ObjectMeta: metav1.ObjectMeta{Name: "credential-contract"}, Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{PolicyName: "credential-contract", ValidationActions: []admissionv1.ValidationAction{admissionv1.Deny}}}, metav1.CreateOptions{})
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		_, err := f.admin.CoreV1().Secrets("tenant").Create(t.Context(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "forbidden-probe"}, Type: corev1.SecretTypeOpaque}, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
		return apierrors.IsInvalid(err)
	}, 10*time.Second, 50*time.Millisecond)
}

func (f *protocolFixture) manager(t *testing.T, name, audience string) string {
	t.Helper()
	_, err := f.admin.CoreV1().ServiceAccounts("managers").Create(t.Context(), &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: name}}, metav1.CreateOptions{})
	if !apierrors.IsAlreadyExists(err) {
		require.NoError(t, err)
	}
	expires := int64(600)
	token, err := f.admin.CoreV1().ServiceAccounts("managers").CreateToken(t.Context(), name, &authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{Audiences: []string{audience}, ExpirationSeconds: &expires}}, metav1.CreateOptions{})
	require.NoError(t, err)
	return token.Status.Token
}

func (f *protocolFixture) client(t *testing.T) *http.Client {
	t.Helper()
	client := *f.standalone.Client()
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	client.Jar = jar
	return &client
}

func protocolRequest(t *testing.T, client *http.Client, method, address string, body any, headers map[string]string) (int, []byte, http.Header) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		require.NoError(t, err)
		reader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(t.Context(), method, address, reader)
	require.NoError(t, err)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := client.Do(request)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return response.StatusCode, raw, response.Header
}

func (f *protocolFixture) request(name, subject string) Create {
	return Create{RequestID: name, Person: Person{Issuer: f.idp.server.URL, Subject: subject}, Namespace: "tenant", Secret: "tenant-credential-model-" + name, Mode: "apply", Verb: verbCreate, Fields: Fields{Type: "object", Properties: map[string]Field{"client_id": {Type: "string", WriteOnly: true}, "client_secret": {Type: "string", WriteOnly: true, MinLength: 1}, "file": {Type: "file", WriteOnly: true}}, Required: []string{"client_id", "client_secret", "file"}}, Consumers: []Consumer{{Kind: "Model", Name: name, Destinations: []string{"https://provider.example.test"}}}}
}

func (f *protocolFixture) open(t *testing.T, creation Create) Status {
	t.Helper()
	return f.openAnswered(t, creation, http.StatusCreated)
}

// reopen opens the same request again, which answers the existing operation.
func (f *protocolFixture) reopen(t *testing.T, creation Create) Status {
	t.Helper()
	return f.openAnswered(t, creation, http.StatusOK)
}

func (f *protocolFixture) openAnswered(t *testing.T, creation Create, answer int) Status {
	t.Helper()
	status, body, headers := protocolRequest(t, f.client(t), http.MethodPost, f.standalone.URL+"/v1/operations", creation, map[string]string{"Authorization": "Bearer " + f.managerToken})
	require.Equal(t, answer, status, string(body))
	var operation Status
	require.NoError(t, json.Unmarshal(body, &operation))
	require.Equal(t, managerAPI+"/"+operation.ID, headers.Get("Location"))
	return operation
}

// name is the Secret an operation writes, chosen when it was opened.
func (f *protocolFixture) name(t *testing.T, id string) string {
	t.Helper()
	stored, err := f.service.store.read(t.Context(), id)
	require.NoError(t, err)
	return stored.Name
}

func (f *protocolFixture) login(t *testing.T, client *http.Client, origin, id, subject string) {
	t.Helper()
	f.idp.mu.Lock()
	f.idp.subject = subject
	f.idp.mu.Unlock()
	status, body, _ := protocolRequest(t, client, http.MethodGet, origin+browserPrefix+"/signin?operation="+id, nil, nil)
	require.Equal(t, http.StatusOK, status, string(body))
}

func (f *protocolFixture) confirmation(t *testing.T, client *http.Client, origin, id string) (Confirmation, string) {
	t.Helper()
	status, body, _ := protocolRequest(t, client, http.MethodGet, origin+browserAPI+"/"+id, nil, readHeaders)
	require.Equal(t, http.StatusOK, status, string(body))
	var confirmation struct {
		Operation Confirmation `json:"operation"`
		CSRF      string       `json:"csrf"`
	}
	require.NoError(t, json.Unmarshal(body, &confirmation))
	return confirmation.Operation, confirmation.CSRF
}

var readHeaders = map[string]string{requestHeader: "1"}

func TestRealAuthenticatedProtocol(t *testing.T) {
	f := protocolSetup(t)
	t.Run("manager boundaries", func(t *testing.T) {
		logged := auditLog(t)
		status, _, headers := protocolRequest(t, f.client(t), http.MethodPost, f.standalone.URL+"/v1/operations", f.request("manager-check", "alice"), map[string]string{"Authorization": "Bearer " + f.manager(t, "unlisted", "credential-api")})
		require.Equal(t, http.StatusForbidden, status, "an authenticated manager RBAC does not allow")
		require.Empty(t, headers.Get("WWW-Authenticate"))
		status, _, headers = protocolRequest(t, f.client(t), http.MethodPost, f.standalone.URL+"/v1/operations", f.request("manager-check", "alice"), map[string]string{"Authorization": "Bearer " + f.manager(t, "models", "wrong-audience")})
		require.Equal(t, http.StatusUnauthorized, status, "a token for another audience")
		require.Equal(t, `Bearer realm="credential-api", error="invalid_token"`, headers.Get("WWW-Authenticate"))
		status, _, headers = protocolRequest(t, f.client(t), http.MethodPost, f.standalone.URL+"/v1/operations", f.request("manager-check", "alice"), nil)
		require.Equal(t, http.StatusUnauthorized, status, "no token")
		require.Equal(t, `Bearer realm="credential-api"`, headers.Get("WWW-Authenticate"))
		reasons := logged("", "refused-manager")
		require.Equal(t, "access review denied create on operations", reasons[0]["reason"], "a ServiceAccount without the role in the namespace")
		require.Equal(t, "tenant", reasons[0]["namespace"])
		require.Equal(t, "token not authenticated for the audience", reasons[1]["reason"])
		creation := f.request("commit-without-recipients", "alice")
		creation.Mode = "commit"
		status, _, _ = protocolRequest(t, f.client(t), http.MethodPost, f.standalone.URL+"/v1/operations", creation, map[string]string{"Authorization": "Bearer " + f.managerToken})
		require.Equal(t, http.StatusBadRequest, status)
		creation = f.request("commit-foreign-key", "alice")
		creation.Mode, creation.Recipients = "commit", []string{f.commitKey.Recipient().String(), f.foreignKey.Recipient().String()}
		status, body, _ := protocolRequest(t, f.client(t), http.MethodPost, f.standalone.URL+"/v1/operations", creation, map[string]string{"Authorization": "Bearer " + f.managerToken})
		require.Equal(t, http.StatusForbidden, status)
		require.NotContains(t, string(body), f.foreignKey.Recipient().String())
		require.NotContains(t, string(body), "Ask an admin")
		foreignKey := logged("", "refused-manager")
		require.Equal(t, "recipient not on the installation's list", foreignKey[len(foreignKey)-1]["reason"])
		require.Equal(t, "commit", foreignKey[len(foreignKey)-1]["mode"])
		creation = f.request("commit", "alice")
		creation.Mode, creation.Recipients = "commit", []string{f.commitKey.Recipient().String()}
		committed := f.open(t, creation)
		require.Equal(t, pending, committed.State)
		applyOnly := f.service.configuration
		applyOnly.CommitRecipients = nil
		withoutKeys, err := New(applyOnly, f.base)
		require.NoError(t, err)
		_, err = withoutKeys.Open(t.Context(), f.modelManager, creation)
		require.ErrorIs(t, err, errUnsupportedMode)
		for _, field := range []string{"organization", "replace", "destinationsOnly", "action"} {
			raw, err := json.Marshal(f.request("removed-"+strings.ToLower(field), "alice")) // #nosec G117 -- The secret field is the Secret's name, not a value.
			require.NoError(t, err)
			var withField map[string]any
			require.NoError(t, json.Unmarshal(raw, &withField))
			withField[field] = true
			status, body, _ := protocolRequest(t, f.client(t), http.MethodPost, f.standalone.URL+"/v1/operations", withField, map[string]string{"Authorization": "Bearer " + f.managerToken})
			require.Equal(t, http.StatusUnprocessableEntity, status, "%s is not part of the request: %s", field, body)
		}
	})
	t.Run("browser apply", func(t *testing.T) {
		origin := f.standalone.URL
		name := "standalone"
		creation := f.request(name, "alice")
		creation.Actor = &Actor{Issuer: f.idp.server.URL, Subject: "agent-builder"}
		creation.Description = "<script>alert('manager')</script>"
		operation := f.open(t, creation)
		require.True(t, strings.HasPrefix(operation.URL, f.standalone.URL+browserPrefix+"/"))
		client := f.client(t)
		f.login(t, client, origin, operation.ID, "alice")
		confirmation, csrf := f.confirmation(t, client, origin, operation.ID)
		require.Equal(t, "agent-builder", confirmation.Actor.Subject)
		input := Save{Version: confirmation.Version, Confirmation: confirmation.Confirmation, Values: map[string]json.RawMessage{"client_id": json.RawMessage(`"synthetic-client"`), "client_secret": json.RawMessage(`"` + sentinel + `"`), "file": json.RawMessage(`"synthetic-file-contents"`)}}
		for _, headers := range []map[string]string{{"Origin": origin}, {"Origin": "https://evil.example.test", "X-CSRF-Token": csrf}} {
			status, body, _ := protocolRequest(t, client, http.MethodPost, origin+browserAPI+"/"+operation.ID+"/save", input, headers)
			require.Equal(t, http.StatusForbidden, status)
			require.NotContains(t, string(body), sentinel)
		}
		status, body, headers := protocolRequest(t, client, http.MethodPost, origin+browserAPI+"/"+operation.ID+"/save", input, map[string]string{"Origin": origin, "X-CSRF-Token": csrf})
		require.Equal(t, http.StatusOK, status, string(body))
		require.Contains(t, string(body), `"state":"complete"`)
		require.NotContains(t, string(body), sentinel)
		require.Contains(t, headers.Get("Cache-Control"), "no-store")
		require.Equal(t, "DENY", headers.Get("X-Frame-Options"))
		require.Equal(t, "same-origin", headers.Get("Cross-Origin-Opener-Policy"), "the window that opened the popup has no handle on it")
		status, body, _ = protocolRequest(t, f.client(t), http.MethodGet, f.standalone.URL+"/v1/operations/"+operation.ID, nil, map[string]string{"Authorization": "Bearer " + f.managerToken})
		require.Equal(t, http.StatusOK, status)
		require.NotContains(t, string(body), sentinel)
		status, _, _ = protocolRequest(t, client, http.MethodPost, origin+browserAPI+"/"+operation.ID+"/save", input, map[string]string{"Origin": origin, "X-CSRF-Token": csrf})
		require.Equal(t, http.StatusForbidden, status, "the session ends with the saved operation")
		again, err := f.service.Save(t.Context(), Person{Issuer: f.idp.server.URL, Subject: "alice"}, f.idp.token(t, "alice", ""), operation.ID, input)
		require.NoError(t, err)
		require.Equal(t, complete, again.State)
	})
	t.Run("commit mode", func(t *testing.T) {
		f.commitMode(t)
	})
	t.Run("browser DOM submissions", func(t *testing.T) {
		module := os.Getenv("CREDENTIAL_API_PLAYWRIGHT")
		if module == "" {
			t.Skip("set CREDENTIAL_API_PLAYWRIGHT to playwright-core/index.mjs")
		}
		for index, origin := range []string{f.standalone.URL, f.standalone.URL} {
			creation := f.request(fmt.Sprintf("dom-%d", index), "alice")
			if index == 1 {
				creation.Fields.Required = nil
				creation.Fields.Properties["region"] = Field{Type: "string", WriteOnly: true, Enum: []string{"eu", "us"}}
			}
			operation := f.open(t, creation)
			f.idp.mu.Lock()
			f.idp.subject = "alice"
			f.idp.mu.Unlock()
			// #nosec G204 G702 -- The fixed executable receives test fixture addresses as separate arguments.
			command := exec.CommandContext(t.Context(), "node", "testdata/browser.mjs", module, origin, operation.ID, []string{"page", "popup"}[index], fmt.Sprintf("dom-%d", index))
			output, err := command.CombinedOutput()
			require.NoError(t, err, string(output))
			require.Contains(t, string(output), "isolation passed")
			status, err := f.service.ManagerStatus(t.Context(), f.modelManager, operation.ID)
			require.NoError(t, err)
			require.Equal(t, complete, status.State)
		}
	})
	t.Run("owner and RBAC", func(t *testing.T) {
		logged := auditLog(t)
		operation := f.open(t, f.request("editor", "editor"))
		client := f.client(t)
		f.login(t, client, f.standalone.URL, operation.ID, "editor")
		status, body, _ := protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserAPI+"/"+operation.ID, nil, readHeaders)
		require.Equal(t, http.StatusForbidden, status)
		require.Contains(t, string(body), "Ask an admin: your sign-in cannot write this Secret")
		denied := logged(operation.ID, "refused")
		require.Len(t, denied, 1)
		require.Equal(t, "access review denied create on the Secret", denied[0]["reason"])
		require.Equal(t, "editor", denied[0]["person_subject"])
		require.Equal(t, f.name(t, operation.ID), denied[0]["secret"])
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		confirmation := Confirmation{Version: stored.Version, Confirmation: stored.Confirmation}
		input := Save{Version: confirmation.Version, Confirmation: confirmation.Confirmation, Values: map[string]json.RawMessage{"client_id": json.RawMessage(`"id"`), "client_secret": json.RawMessage(`"secret"`), "file": json.RawMessage(`"file"`)}}
		_, err = f.service.Save(t.Context(), stored.Person, f.idp.token(t, "editor", ""), operation.ID, input)
		require.ErrorIs(t, err, errSecretWriteDenied)
		require.Equal(t, "Secret write: Forbidden (403)", logged(operation.ID, "refused")[1]["reason"])
		for _, person := range []Person{{Issuer: f.idp.server.URL, Subject: "admin"}, {Issuer: f.idp.server.URL + "/other", Subject: "editor"}} {
			_, err := f.service.Confirmation(t.Context(), person, "", operation.ID)
			require.ErrorIs(t, err, errSignInMismatch)
		}
		require.Len(t, logged(operation.ID, "refused-owner"), 2)
		_, err = f.service.Confirmation(t.Context(), stored.Person, "not-a-token", operation.ID)
		require.ErrorIs(t, err, errTokenRejected, "a token the API server rejects asks for a new sign-in, not an admin")
		require.Equal(t, "access review: Unauthorized (401)", logged(operation.ID, "refused")[2]["reason"])

		mallory := f.client(t)
		own := f.open(t, f.request("mallory", "mallory"))
		f.login(t, mallory, f.standalone.URL, own.ID, "mallory")
		status, body, headers := protocolRequest(t, mallory, http.MethodGet, f.standalone.URL+browserAPI+"/"+operation.ID, nil, readHeaders)
		require.Equal(t, http.StatusForbidden, status)
		require.Contains(t, string(body), "opened for another sign-in")
		require.Contains(t, headers.Get("Set-Cookie"), "Max-Age=0", "another sign-in's session ends, so a reload offers sign-in")
		status, body, _ = protocolRequest(t, mallory, http.MethodGet, f.standalone.URL+browserAPI+"/"+own.ID, nil, readHeaders)
		require.Equal(t, http.StatusForbidden, status)
		require.Contains(t, string(body), errNoSession.Error())
		users, err := sharedk8s.NewUserClients(f.base, nil)
		require.NoError(t, err)
		caller, err := users.ForToken(f.idp.token(t, "alice", ""))
		require.NoError(t, err)
		for _, verb := range []string{"get", "list", "watch", "patch"} {
			decision, _, err := caller.Authorizer().Authorize(t.Context(), authorizer.AttributesRecord{Verb: verb, Resource: "secrets", Namespace: "tenant", ResourceRequest: true})
			require.NoError(t, err)
			require.NotEqual(t, authorizer.DecisionAllow, decision)
		}
	})
	t.Run("browser host and OAuth state rejection", func(t *testing.T) {
		operation := f.open(t, f.request("oauth-state", "alice"))
		client := f.client(t)
		client.CheckRedirect = func(request *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }
		status, _, headers := protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserPrefix+"/signin?operation="+operation.ID, nil, nil)
		require.Equal(t, http.StatusFound, status)
		location, err := url.Parse(headers.Get("Location"))
		require.NoError(t, err)
		require.Equal(t, "S256", location.Query().Get("code_challenge_method"))
		require.NotEmpty(t, location.Query().Get("state"))
		status, body, _ := protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserPrefix+"/callback?state=wrong&code=synthetic", nil, nil)
		require.Equal(t, http.StatusForbidden, status)
		require.NotContains(t, string(body), "tenant")
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.standalone.URL+browserPrefix+"/"+operation.ID, nil)
		require.NoError(t, err)
		request.Host = "unlisted.example.test"
		response, err := client.Do(request)
		require.NoError(t, err)
		defer func() { _ = response.Body.Close() }()
		require.Equal(t, http.StatusBadRequest, response.StatusCode)
	})
	t.Run("encrypted sessions cannot be relocated", func(t *testing.T) {
		operation := f.open(t, f.request("session-binding", "alice"))
		owner := f.client(t)
		f.login(t, owner, f.standalone.URL, operation.ID, "alice")
		origin, err := url.Parse(f.standalone.URL)
		require.NoError(t, err)
		var ownerCookie string
		for _, cookie := range owner.Jar.Cookies(origin) {
			if cookie.Name == "__Host-"+sessionCookie {
				ownerCookie = cookie.Value
			}
		}
		require.NotEmpty(t, ownerCookie)
		ciphertext, err := f.redis.Get(cacheKey("session", f.standalone.URL, ownerCookie))
		require.NoError(t, err)
		attackerCookie := randomToken()
		require.NoError(t, f.redis.Set(cacheKey("session", f.standalone.URL, attackerCookie), ciphertext))
		attacker := f.client(t)
		attacker.Jar.SetCookies(origin, []*http.Cookie{{Name: "__Host-" + sessionCookie, Value: attackerCookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}})
		status, body, _ := protocolRequest(t, attacker, http.MethodGet, f.standalone.URL+browserAPI+"/"+operation.ID, nil, readHeaders)
		require.Equal(t, http.StatusForbidden, status)
		require.NotContains(t, string(body), "csrf")
	})
	t.Run("expiry cancellation and stale confirmation", func(t *testing.T) {
		operation := f.open(t, f.request("cancel", "alice"))
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		require.ErrorIs(t, f.service.Cancel(t.Context(), stored.Person, stored.ID, "stale"), errOperationChanged)
		require.NoError(t, f.service.Cancel(t.Context(), stored.Person, stored.ID, stored.Version))
		_, err = f.service.Save(t.Context(), stored.Person, f.idp.token(t, "alice", ""), stored.ID, Save{Version: stored.Version, Confirmation: stored.Confirmation})
		require.ErrorIs(t, err, errOperationChanged)
		operation = f.open(t, f.request("expiry", "alice"))
		stored, err = f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		stored.ExpiresAt = time.Now().Add(-time.Second)
		require.NoError(t, f.service.store.put(t.Context(), stored))
		_, err = f.service.Confirmation(t.Context(), stored.Person, "", stored.ID)
		require.ErrorIs(t, err, errOperationGone)
	})
	t.Run("concurrent saves and interrupted receipt", func(t *testing.T) {
		operation := f.open(t, f.request("concurrent", "alice"))
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		input := Save{Version: stored.Version, Confirmation: stored.Confirmation, Values: map[string]json.RawMessage{"client_id": json.RawMessage(`"id"`), "client_secret": json.RawMessage(`"` + sentinel + `"`), "file": json.RawMessage(`"file"`)}}
		token := f.idp.token(t, "alice", "")
		start := make(chan struct{})
		results := make(chan error, 2)
		for range 2 {
			go func() {
				<-start
				_, err := f.service.Save(t.Context(), stored.Person, token, stored.ID, input)
				results <- err
			}()
		}
		close(start)
		first, second := <-results, <-results
		require.True(t, first == nil || second == nil)
		for _, err := range []error{first, second} {
			require.True(t, err == nil || err == errOperationChanged || err == errOutcomeUncertain)
		}
		creation := f.request("lost-receipt", "alice")
		operation = f.open(t, creation)
		stored, err = f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		interrupted, err := New(f.service.configuration, f.base)
		require.NoError(t, err)
		var writes atomic.Int32
		interrupted.users, err = sharedk8s.NewUserClients(f.base, func(next http.RoundTripper) http.RoundTripper {
			return transportFunc(func(request *http.Request) (*http.Response, error) {
				response, err := next.RoundTrip(request)
				if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/secrets") && request.URL.Query().Get("dryRun") == "" {
					writes.Add(1)
					if response != nil {
						_ = response.Body.Close()
					}
					return nil, io.ErrUnexpectedEOF
				}
				return response, err
			})
		})
		require.NoError(t, err)
		input.Version = stored.Version
		input.Confirmation = stored.Confirmation
		_, err = interrupted.Save(t.Context(), stored.Person, token, stored.ID, input)
		require.ErrorIs(t, err, errOutcomeUncertain)
		restarted, err := New(f.service.configuration, f.base)
		require.NoError(t, err)
		_, err = restarted.Save(t.Context(), stored.Person, token, stored.ID, input)
		require.ErrorIs(t, err, errOutcomeUncertain)
		require.EqualValues(t, 1, writes.Load())
		status, err := restarted.ManagerStatus(t.Context(), f.modelManager, stored.ID)
		require.NoError(t, err)
		require.Equal(t, uncertain, status.State)
	})
	t.Run("an update confirmation pins the Secret version and re-pins after a conflict", func(t *testing.T) {
		creation := f.request("replacement", "alice")
		operation := f.open(t, creation)
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		token := f.idp.token(t, "alice", "")
		values := map[string]json.RawMessage{"client_id": json.RawMessage(`"id"`), "client_secret": json.RawMessage(`"original"`), "file": json.RawMessage(`"file"`)}
		_, err = f.service.Save(t.Context(), stored.Person, token, stored.ID, Save{Version: stored.Version, Confirmation: stored.Confirmation, Values: values})
		require.NoError(t, err)
		creation.RequestID = "replace-first"
		creation.Verb, creation.Secret = verbUpdate, stored.Name
		first := f.open(t, creation)
		creation.RequestID = "replace-second"
		creation.Consumers = []Consumer{{Kind: "Model", Name: "replacement", Destinations: []string{"provider:Second"}}}
		second := f.open(t, creation)
		firstConfirmation, err := f.service.Confirmation(t.Context(), stored.Person, token, first.ID)
		require.NoError(t, err)
		secondConfirmation, err := f.service.Confirmation(t.Context(), stored.Person, token, second.ID)
		require.NoError(t, err)
		pinned, err := f.service.store.read(t.Context(), second.ID)
		require.NoError(t, err)
		require.NotEmpty(t, pinned.ExpectedVersion)
		_, err = f.service.Save(t.Context(), stored.Person, token, first.ID, Save{Version: firstConfirmation.Version, Confirmation: firstConfirmation.Confirmation, Values: values})
		require.NoError(t, err)
		written, err := f.admin.CoreV1().Secrets("tenant").Get(t.Context(), stored.Name, metav1.GetOptions{})
		require.NoError(t, err)
		_, err = f.service.Save(t.Context(), stored.Person, token, second.ID, Save{Version: secondConfirmation.Version, Confirmation: secondConfirmation.Confirmation, Values: values})
		require.ErrorIs(t, err, errOperationChanged)
		list, err := f.admin.CoreV1().ConfigMaps("tenant").Get(t.Context(), destinations.ConfigMapName, metav1.GetOptions{})
		require.NoError(t, err)
		require.Equal(t, "https://provider.example.test", list.Data[stored.Name], "a refused Secret write adds no destination")
		released, err := f.service.store.read(t.Context(), second.ID)
		require.NoError(t, err)
		require.Equal(t, pending, released.State)
		require.Empty(t, released.ExpectedVersion, "the next confirmation pins the Secret's new version")

		again, err := f.service.Confirmation(t.Context(), stored.Person, token, second.ID)
		require.NoError(t, err)
		repinned, err := f.service.store.read(t.Context(), second.ID)
		require.NoError(t, err)
		require.Equal(t, written.ResourceVersion, repinned.ExpectedVersion)
		saved, err := f.service.Save(t.Context(), stored.Person, token, second.ID, Save{Version: again.Version, Confirmation: again.Confirmation, Values: values})
		require.NoError(t, err)
		require.Equal(t, complete, saved.State)
		require.Equal(t, []string{"https://provider.example.test", "provider:Second"}, saved.Destinations, "an update with values keeps the destinations the entry held")
		list, err = f.admin.CoreV1().ConfigMaps("tenant").Get(t.Context(), destinations.ConfigMapName, metav1.GetOptions{})
		require.NoError(t, err)
		require.Equal(t, "https://provider.example.test,provider:Second", list.Data[stored.Name])
	})
	t.Run("a Secret written during the save releases the claim and the next confirmation re-pins", func(t *testing.T) {
		creation := f.request("racing", "alice")
		operation := f.open(t, creation)
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		token := f.idp.token(t, "alice", "")
		values := map[string]json.RawMessage{"client_id": json.RawMessage(`"id"`), "client_secret": json.RawMessage(`"original"`), "file": json.RawMessage(`"file"`)}
		_, err = f.service.Save(t.Context(), stored.Person, token, stored.ID, Save{Version: stored.Version, Confirmation: stored.Confirmation, Values: values})
		require.NoError(t, err)
		creation.RequestID, creation.Verb, creation.Secret = "racing-update", verbUpdate, stored.Name
		creation.Consumers = []Consumer{{Kind: "Model", Name: "racing", Destinations: []string{"provider:Racing"}}}
		update := f.open(t, creation)
		confirmation, err := f.service.Confirmation(t.Context(), stored.Person, token, update.ID)
		require.NoError(t, err)

		secrets := f.admin.CoreV1().Secrets("tenant")
		var raced atomic.Bool
		racing := f.withTransport(t, func(request *http.Request) bool {
			if request.Method == http.MethodPut && strings.HasSuffix(request.URL.Path, "/secrets/"+stored.Name) && request.URL.Query().Get("dryRun") == "" && raced.CompareAndSwap(false, true) {
				secret, err := secrets.Get(t.Context(), stored.Name, metav1.GetOptions{})
				require.NoError(t, err)
				secret.Annotations["example.test/written-meanwhile"] = "true"
				_, err = secrets.Update(t.Context(), secret, metav1.UpdateOptions{})
				require.NoError(t, err)
			}
			return false
		})
		_, err = racing.Save(t.Context(), stored.Person, token, update.ID, Save{Version: confirmation.Version, Confirmation: confirmation.Confirmation, Values: values})
		require.True(t, raced.Load())
		require.ErrorIs(t, err, errOperationChanged)
		require.Equal(t, "https://provider.example.test", f.list(t, "tenant")[stored.Name], "a refused Secret write adds no destination")
		released, err := f.service.store.read(t.Context(), update.ID)
		require.NoError(t, err)
		require.Equal(t, pending, released.State)
		require.Empty(t, released.ExpectedVersion)

		saved, err := f.saveAs(t, "alice", update.ID, values)
		require.NoError(t, err, "the next confirmation pins the version written meanwhile")
		require.Equal(t, complete, saved.State)
		require.Equal(t, []string{"https://provider.example.test", "provider:Racing"}, saved.Destinations)
	})
	t.Run("audit failure recovers without another Secret write", func(t *testing.T) {
		creation := f.request("audit-failure", "admin")
		operation := f.open(t, creation)
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		base := rest.CopyConfig(f.base)
		base.ContentType = "application/json"
		base.WrapTransport = func(next http.RoundTripper) http.RoundTripper {
			return transportFunc(func(request *http.Request) (*http.Response, error) {
				if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/configmaps") {
					body, err := io.ReadAll(request.Body)
					if err != nil {
						return nil, err
					}
					request.Body = io.NopCloser(bytes.NewReader(body))
					var item corev1.ConfigMap
					if json.Unmarshal(body, &item) == nil && strings.Contains(item.Data["audit"], `"outcome":"complete"`) {
						return nil, io.ErrUnexpectedEOF
					}
				}
				return next.RoundTrip(request)
			})
		}
		interrupted, err := New(f.service.configuration, base)
		require.NoError(t, err)
		input := Save{Version: stored.Version, Confirmation: stored.Confirmation, Values: map[string]json.RawMessage{"client_id": json.RawMessage(`"id"`), "client_secret": json.RawMessage(`"` + sentinel + `"`), "file": json.RawMessage(`"file"`)}}
		token := f.idp.token(t, "admin", "")
		_, err = interrupted.Save(t.Context(), stored.Person, token, stored.ID, input)
		require.ErrorIs(t, err, errOutcomeUncertain)
		stored, err = f.service.store.read(t.Context(), stored.ID)
		require.NoError(t, err)
		require.NotEmpty(t, stored.WriteResourceVersion)
		status, err := f.service.Save(t.Context(), stored.Person, token, stored.ID, input)
		require.NoError(t, err)
		require.Equal(t, complete, status.State)
	})
	t.Run("capacity reservation is shared across replicas", func(t *testing.T) {
		_, err := f.admin.CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "quota-test"}}, metav1.CreateOptions{})
		require.NoError(t, err)
		configuration := f.service.configuration
		configuration.Namespace = "quota-test"
		configuration.Capacity = 2
		first, err := New(configuration, f.base)
		require.NoError(t, err)
		second, err := New(configuration, f.base)
		require.NoError(t, err)
		results := make(chan error, 3)
		start := make(chan struct{})
		for index, service := range []*Service{first, second, first} {
			go func() {
				<-start
				_, err := service.Open(t.Context(), f.modelManager, f.request(fmt.Sprintf("quota-%d", index), "alice"))
				results <- err
			}()
		}
		close(start)
		success := 0
		for range 3 {
			err := <-results
			if err == nil {
				success++
			} else {
				require.ErrorIs(t, err, errRateLimited)
			}
		}
		require.Equal(t, 2, success)
	})
	t.Run("manager withdraws and outcomes outlive expiry", func(t *testing.T) {
		creation := f.request("withdrawn", "alice")
		operation := f.open(t, creation)
		status, body, _ := protocolRequest(t, f.client(t), http.MethodPost, f.standalone.URL+"/v1/operations/"+operation.ID+"/cancel", nil, map[string]string{"Authorization": "Bearer " + f.otherToken})
		require.Equal(t, http.StatusNotFound, status, string(body))
		status, body, _ = protocolRequest(t, f.client(t), http.MethodPost, f.standalone.URL+"/v1/operations/"+operation.ID+"/cancel", nil, map[string]string{"Authorization": "Bearer " + f.managerToken})
		require.Equal(t, http.StatusOK, status, string(body))
		require.Contains(t, string(body), `"state":"cancelled"`)
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		_, err = f.service.Save(t.Context(), stored.Person, f.idp.token(t, "alice", ""), stored.ID, Save{Version: stored.Version, Confirmation: stored.Confirmation, Values: map[string]json.RawMessage{"client_id": json.RawMessage(`"id"`), "client_secret": json.RawMessage(`"secret"`), "file": json.RawMessage(`"file"`)}})
		require.ErrorIs(t, err, errOperationChanged)
		stored.ExpiresAt = time.Now().Add(-time.Minute)
		require.NoError(t, f.service.store.put(t.Context(), stored))
		retained, err := f.service.ManagerStatus(t.Context(), f.modelManager, stored.ID)
		require.NoError(t, err)
		require.Equal(t, cancelled, retained.State)
		reopened := f.reopen(t, creation)
		require.Equal(t, cancelled, reopened.State, "a retry of the same request keeps its outcome")

		creation = f.request("retained-complete", "alice")
		operation = f.open(t, creation)
		stored, err = f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		_, err = f.service.Save(t.Context(), stored.Person, f.idp.token(t, "alice", ""), stored.ID, Save{Version: stored.Version, Confirmation: stored.Confirmation, Values: map[string]json.RawMessage{"client_id": json.RawMessage(`"id"`), "client_secret": json.RawMessage(`"secret"`), "file": json.RawMessage(`"file"`)}})
		require.NoError(t, err)
		stored, err = f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		stored.ExpiresAt = time.Now().Add(-time.Minute)
		require.NoError(t, f.service.store.put(t.Context(), stored))
		require.Equal(t, complete, f.reopen(t, creation).State)
		status, body, _ = protocolRequest(t, f.client(t), http.MethodPost, f.standalone.URL+"/v1/operations/"+operation.ID+"/cancel", nil, map[string]string{"Authorization": "Bearer " + f.managerToken})
		require.Equal(t, http.StatusOK, status, string(body))
		require.Contains(t, string(body), `"state":"complete"`)
		stored.ExpiresAt = time.Now().Add(-retention - time.Minute)
		require.NoError(t, f.service.store.put(t.Context(), stored))
		_, err = f.service.ManagerStatus(t.Context(), f.modelManager, stored.ID)
		require.ErrorIs(t, err, errOperationGone)
	})
	t.Run("audit records only follow a claimed write", func(t *testing.T) {
		operation := f.open(t, f.request("audit-bound", "alice"))
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		records := func() []string {
			items, err := f.admin.CoreV1().ConfigMaps("agent-platform-credential-api").List(t.Context(), metav1.ListOptions{LabelSelector: auditOperationLabel + "=" + stored.ID})
			require.NoError(t, err)
			var outcomes []string
			for _, item := range items.Items {
				var entry audit
				require.NoError(t, json.Unmarshal([]byte(item.Data["audit"]), &entry))
				outcomes = append(outcomes, string(entry.Outcome))
			}
			return outcomes
		}
		stranger := Person{Issuer: f.idp.server.URL, Subject: "mallory"}
		for range 10 {
			_, err := f.service.Save(t.Context(), stranger, f.idp.token(t, "mallory", ""), stored.ID, Save{Version: stored.Version})
			require.ErrorIs(t, err, errSignInMismatch)
		}
		valid := map[string]json.RawMessage{"client_id": json.RawMessage(`"id"`), "client_secret": json.RawMessage(`"secret"`), "file": json.RawMessage(`"file"`)}
		token := f.idp.token(t, "alice", "")
		for range 10 {
			_, err := f.service.Save(t.Context(), stored.Person, token, stored.ID, Save{Version: "stale", Confirmation: stored.Confirmation, Values: valid})
			require.ErrorIs(t, err, errOperationChanged)
			_, err = f.service.Save(t.Context(), stored.Person, token, stored.ID, Save{Version: stored.Version, Confirmation: stored.Confirmation, Values: map[string]json.RawMessage{"client_id": json.RawMessage(`1`)}})
			require.ErrorIs(t, err, errMalformedRequest)
		}
		require.Empty(t, records(), "refusals are logged, not kept as ConfigMaps")
		results := make(chan error, 16)
		start := make(chan struct{})
		for range 16 {
			go func() {
				<-start
				_, err := f.service.Save(t.Context(), stored.Person, token, stored.ID, Save{Version: stored.Version, Confirmation: stored.Confirmation, Values: valid})
				results <- err
			}()
		}
		close(start)
		succeeded := 0
		for range 16 {
			if <-results == nil {
				succeeded++
			}
		}
		require.Equal(t, 1, succeeded)
		require.ElementsMatch(t, []string{"attempt", complete}, records(), "concurrent saves leave one attempt and one outcome")
	})
	t.Run("browser reads and sign-ins refuse what the page would not send", func(t *testing.T) {
		operation := f.open(t, f.request("read-header", "alice"))
		client := f.client(t)
		f.login(t, client, f.standalone.URL, operation.ID, "alice")
		for _, headers := range []map[string]string{nil, {requestHeader: "1", "Sec-Fetch-Site": "cross-site"}} {
			status, body, _ := protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserAPI+"/"+operation.ID, nil, headers)
			require.Equal(t, http.StatusForbidden, status)
			require.NotContains(t, string(body), "csrf")
		}
		before := len(f.redis.Keys())
		unknown := strings.Repeat("0", 48)
		status, _, _ := protocolRequest(t, f.client(t), http.MethodGet, f.standalone.URL+browserPrefix+"/signin?operation="+unknown, nil, nil)
		require.Equal(t, http.StatusNotFound, status)
		require.Len(t, f.redis.Keys(), before, "an unknown operation allocates no sign-in state")
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.standalone.URL+"/v1/operations/"+operation.ID, nil)
		require.NoError(t, err)
		request.Host = "credential-api.agent-platform-credential-api.svc"
		request.Header.Set("Authorization", "Bearer "+f.managerToken)
		response, err := f.client(t).Do(request)
		require.NoError(t, err)
		_ = response.Body.Close()
		require.Equal(t, http.StatusOK, response.StatusCode, "managers reach the API through the in-cluster Service")
	})
	t.Run("unknown operations never spend the shared sign-in bucket", func(t *testing.T) {
		signIns := f.browser.signIns
		t.Cleanup(func() { f.browser.signIns = signIns })
		f.browser.signIns = rate.NewLimiter(rate.Limit(0), 1)
		known := f.open(t, f.request("bucket", "alice"))
		unknown := strings.Repeat("ab", 24)
		f.requestsMu.Lock()
		f.requests = nil
		f.requestsMu.Unlock()
		for range 3 {
			status, _, _ := protocolRequest(t, f.client(t), http.MethodGet, f.standalone.URL+browserPrefix+"/signin?operation="+unknown, nil, nil)
			require.Equal(t, http.StatusNotFound, status)
		}
		f.requestsMu.Lock()
		require.NotContains(t, f.requests, "GET /api/v1/namespaces/agent-platform-credential-api/configmaps/credential-"+unknown, "the watch answers for unknown operations")
		f.requestsMu.Unlock()
		require.True(t, f.browser.signIns.Allow(), "the bucket is untouched")
		status, _, _ := protocolRequest(t, f.client(t), http.MethodGet, f.standalone.URL+browserPrefix+"/signin?operation="+known.ID, nil, nil)
		require.Equal(t, http.StatusTooManyRequests, status, "a known operation still spends the bucket")
	})
	t.Run("chart routes drop the origin port", func(t *testing.T) {
		// #nosec G204 -- The fixed executable receives fixed test values as separate arguments.
		command := exec.CommandContext(t.Context(), "helm", "template", "credential-api", "../../helm/credential-api", "--namespace", "agent-platform-credential-api", "-f", "../../helm/credential-api/ci/ci-values.yaml", "--set", "credentialOrigin=https://credentials.example.test:8443", "--set", "gatewayAPI.enabled=true", "--set", "gatewayAPI.parentRefs[0].name=gateway", "--set", "ingress.enabled=true", "--set", "ingress.tlsSecretName=credential-tls")
		rendered, err := command.CombinedOutput()
		require.NoError(t, err, string(rendered))
		decoder := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(rendered), 4096)
		routes := 0
		for {
			var object unstructured.Unstructured
			err := decoder.Decode(&object)
			if err == io.EOF {
				break
			}
			require.NoError(t, err)
			switch object.GetKind() {
			case "HTTPRoute":
				hostnames, _, err := unstructured.NestedStringSlice(object.Object, "spec", "hostnames")
				require.NoError(t, err)
				for _, hostname := range hostnames {
					require.NotContains(t, hostname, ":", object.GetName())
				}
				routes++
			case "Ingress":
				rules, _, err := unstructured.NestedSlice(object.Object, "spec", "rules")
				require.NoError(t, err)
				for _, rule := range rules {
					require.NotContains(t, rule.(map[string]any)["host"], ":", object.GetName())
				}
				routes++
			}
		}
		require.Equal(t, 2, routes)
	})
	t.Run("admission refuses a write to a recreated namespace", func(t *testing.T) {
		// #nosec G204 -- The fixed executable receives fixed test values as separate arguments.
		command := exec.CommandContext(t.Context(), "helm", "template", "credential-api", "../../helm/credential-api", "--namespace", "admission-test", "-f", "../../helm/credential-api/ci/ci-values.yaml", "--show-only", "templates/admission.yaml")
		rendered, err := command.CombinedOutput()
		require.NoError(t, err, string(rendered))
		client, err := dynamic.NewForConfig(f.base)
		require.NoError(t, err)
		decoder := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(rendered), 4096)
		for {
			var object unstructured.Unstructured
			err := decoder.Decode(&object)
			if err == io.EOF {
				break
			}
			require.NoError(t, err)
			resource, _ := meta.UnsafeGuessKindToResource(object.GroupVersionKind())
			_, err = client.Resource(resource).Create(t.Context(), &object, metav1.CreateOptions{})
			require.NoError(t, err)
		}
		namespace, err := f.admin.CoreV1().Namespaces().Get(t.Context(), "tenant", metav1.GetOptions{})
		require.NoError(t, err)
		current := string(namespace.UID)
		previous := "00000000-0000-0000-0000-000000000000"
		probe := func(namespaceUID string) error {
			_, err := f.admin.CoreV1().Secrets("tenant").Create(t.Context(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "tenant-credential-model-probe", Annotations: map[string]string{namespaceUIDAnnotation: namespaceUID}}, Type: corev1.SecretTypeOpaque}, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
			return err
		}
		refused := func(err error) bool { return apierrors.IsInvalid(err) || apierrors.IsForbidden(err) }
		require.Eventually(t, func() bool { return refused(probe(previous)) }, 10*time.Second, 50*time.Millisecond)
		require.NoError(t, probe(current))
		_, err = f.admin.RbacV1().RoleBindings("tenant").Create(t.Context(), &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "restore"}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "credential-writer"}, Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "restore", Namespace: "managers"}}}, metav1.CreateOptions{})
		require.NoError(t, err)
		restorer := rest.CopyConfig(f.base)
		restorer.WrapTransport = nil
		restorer.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:managers:restore", Groups: []string{"system:serviceaccounts", "system:authenticated"}}
		restore, err := kubernetes.NewForConfig(restorer)
		require.NoError(t, err)
		require.Eventually(t, func() bool {
			_, err := restore.CoreV1().Secrets("tenant").Create(t.Context(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "tenant-credential-model-restored", Annotations: map[string]string{namespaceUIDAnnotation: previous}}, Type: corev1.SecretTypeOpaque}, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
			return err == nil
		}, 10*time.Second, 50*time.Millisecond, "a ServiceAccount restoring a Secret into a recreated namespace is not refused")

		operation := f.open(t, f.request("recreated", "alice"))
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		input := Save{Version: stored.Version, Confirmation: stored.Confirmation, Values: map[string]json.RawMessage{"client_id": json.RawMessage(`"id"`), "client_secret": json.RawMessage(`"secret"`), "file": json.RawMessage(`"file"`)}}
		stored.NamespaceUID = previous
		require.NoError(t, f.service.store.put(t.Context(), stored))
		input.Version = stored.Version
		secret := (&secretWrite{operation: stored}).secret(map[string][]byte{"client_id": []byte("id")})
		_, err = f.admin.CoreV1().Secrets("tenant").Create(t.Context(), secret, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
		require.True(t, refused(err), "the write itself is refused, independent of the service's early check")
		_, err = f.service.Save(t.Context(), stored.Person, f.idp.token(t, "alice", ""), stored.ID, input)
		require.ErrorIs(t, err, errOperationChanged)

		operation = f.open(t, f.request("annotated", "alice"))
		stored, err = f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		input.Version, input.Confirmation = stored.Version, stored.Confirmation
		_, err = f.service.Save(t.Context(), stored.Person, f.idp.token(t, "alice", ""), stored.ID, input)
		require.NoError(t, err)
		written, err := f.admin.CoreV1().Secrets("tenant").Get(t.Context(), stored.Name, metav1.GetOptions{})
		require.NoError(t, err)
		require.Equal(t, map[string]string{operationAnnotation: stored.ID, namespaceUIDAnnotation: current}, written.Annotations, "the namespace UID is the only identity bound")
		require.Empty(t, written.Labels, "where a credential goes is on the list, not the Secret")
	})
	t.Run("errors never repeat values and Valkey outages stay local", func(t *testing.T) {
		operation := f.open(t, f.request("echo", "alice"))
		client := f.client(t)
		f.login(t, client, f.standalone.URL, operation.ID, "alice")
		confirmation, csrf := f.confirmation(t, client, f.standalone.URL, operation.ID)
		headers := map[string]string{"Origin": f.standalone.URL, "X-CSRF-Token": csrf}
		for _, body := range []any{
			map[string]any{"confirmation": confirmation.Confirmation, "values": map[string]string{"client_secret": sentinel}},
			map[string]any{"version": confirmation.Version, "confirmation": confirmation.Confirmation, "values": sentinel},
			map[string]any{"version": confirmation.Version, "confirmation": confirmation.Confirmation, "values": map[string]string{"client_secret": sentinel}, "extra": sentinel},
		} {
			status, response, _ := protocolRequest(t, client, http.MethodPost, f.standalone.URL+browserAPI+"/"+operation.ID+"/save", body, headers)
			require.Equal(t, http.StatusUnprocessableEntity, status, string(response))
			require.NotContains(t, string(response), sentinel)
		}
		f.redis.SetError("synthetic outage")
		defer f.redis.SetError("")
		status, _, _ := protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserAPI+"/"+operation.ID, nil, readHeaders)
		require.Equal(t, http.StatusServiceUnavailable, status, "the person is told the service is unavailable, not that their sign-in is wrong")
		status, _, _ = protocolRequest(t, f.client(t), http.MethodGet, f.standalone.URL+"/readyz", nil, nil)
		require.Equal(t, http.StatusOK, status, "a shared Valkey outage does not withdraw the replica")
		status, body, _ := protocolRequest(t, f.client(t), http.MethodGet, f.standalone.URL+managerAPI+"/"+operation.ID, nil, map[string]string{"Authorization": "Bearer " + f.managerToken})
		require.Equal(t, http.StatusOK, status, string(body))
	})
	t.Run("rendered chart server dry run", func(t *testing.T) {
		// #nosec G204 -- The fixed executable receives loopback fixture addresses as separate arguments.
		command := exec.CommandContext(t.Context(), "helm", "--kube-context", "credential-api-envtest", "template", "credential-api", "../../helm/credential-api", "--namespace", "agent-platform-credential-api", "-f", "../../helm/credential-api/ci/ci-values.yaml", "--set", "installation=protocol", "--set", "credentialOrigin=https://credentials.example.test", "--set", "ingress.enabled=true", "--set", "ingress.tlsSecretName=credential-tls", "--set", "oauth.issuer="+f.idp.server.URL)
		rendered, err := command.CombinedOutput()
		require.NoError(t, err, string(rendered))
		decoder := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(rendered), 4096)
		client, err := dynamic.NewForConfig(f.base)
		require.NoError(t, err)
		count := 0
		for {
			var object unstructured.Unstructured
			err := decoder.Decode(&object)
			if err == io.EOF {
				break
			}
			require.NoError(t, err)
			if object.GetKind() == "" {
				continue
			}
			resource, _ := meta.UnsafeGuessKindToResource(object.GroupVersionKind())
			_, err = client.Resource(resource).Namespace(object.GetNamespace()).Create(t.Context(), &object, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
			require.NoError(t, err, object.GetKind())
			count++
		}
		require.GreaterOrEqual(t, count, 10)
	})
	t.Run("metadata and session isolation", func(t *testing.T) {
		items, err := f.admin.CoreV1().ConfigMaps("agent-platform-credential-api").List(t.Context(), metav1.ListOptions{})
		require.NoError(t, err)
		body, err := json.Marshal(items)
		require.NoError(t, err)
		for _, value := range []string{sentinel, base64.StdEncoding.EncodeToString([]byte(sentinel)), f.managerToken, "synthetic-file-contents"} {
			require.NotContains(t, string(body), value)
		}
		require.Contains(t, string(body), `\"outcome\":\"complete\"`)
		require.Contains(t, string(body), `\"outcome\":\"attempt\"`)
		for _, key := range f.redis.Keys() {
			value, err := f.redis.Get(key)
			require.NoError(t, err)
			require.NotContains(t, value, sentinel)
			require.NotContains(t, value, "synthetic-access")
			require.NotContains(t, value, `"token"`)
		}
		f.requestsMu.Lock()
		defer f.requestsMu.Unlock()
		for _, request := range f.requests {
			if strings.Contains(request, "/secrets") {
				require.True(t, strings.HasPrefix(request, "POST ") || strings.HasPrefix(request, "PUT "), request)
			}
		}
	})
	t.Run("browser routes answer people with pages", func(t *testing.T) {
		client := f.client(t)
		status, body, headers := protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserPrefix+"/app.css", nil, nil)
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, "text/css; charset=utf-8", headers.Get("Content-Type"))
		require.Contains(t, string(body), "--fg-primary:#002645", "the agent shell's text colour")
		require.NotContains(t, string(body), "prefers-color-scheme", "the agent shell renders light only")

		status, body, headers = protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserPrefix+"/signin?operation="+strings.Repeat("0", 48), nil, nil)
		require.Equal(t, http.StatusNotFound, status)
		require.Equal(t, "text/html; charset=utf-8", headers.Get("Content-Type"))
		require.Contains(t, string(body), "This request is gone")

		mine := f.open(t, f.request("pages-mine", "alice"))
		theirs := f.open(t, f.request("pages-theirs", "editor"))
		f.idp.mu.Lock()
		f.idp.subject = "alice"
		f.idp.mu.Unlock()
		status, body, headers = protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserPrefix+"/signin?operation="+theirs.ID, nil, nil)
		require.Equal(t, http.StatusForbidden, status)
		require.Equal(t, "text/html; charset=utf-8", headers.Get("Content-Type"))
		require.Contains(t, string(body), "This request was started with another login")
		require.Contains(t, string(body), `href="/credentials/signin?operation=`+theirs.ID+`"`)

		f.login(t, client, f.standalone.URL, mine.ID, "alice")
		status, body, _ = protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserPrefix+"/"+theirs.ID, nil, nil)
		require.Equal(t, http.StatusForbidden, status)
		require.Contains(t, string(body), "<body "+otherLoginMarker+">")
		status, body, _ = protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserPrefix+"/"+mine.ID, nil, nil)
		require.Equal(t, http.StatusOK, status)
		require.NotContains(t, string(body), otherLoginMarker)

		for _, headers := range []map[string]string{readHeaders, {"Origin": f.standalone.URL}, {"Origin": "https://elsewhere.example.test", requestHeader: "1"}, {"Origin": f.standalone.URL, requestHeader: "1", "Sec-Fetch-Site": "cross-site"}} {
			status, _, _ = protocolRequest(t, client, http.MethodPost, f.standalone.URL+browserPrefix+"/signout", nil, headers)
			require.Equal(t, http.StatusForbidden, status, headers)
		}
		status, _, headers = protocolRequest(t, client, http.MethodPost, f.standalone.URL+browserPrefix+"/signout", nil, map[string]string{"Origin": f.standalone.URL, requestHeader: "1"})
		require.Equal(t, http.StatusNoContent, status)
		require.Contains(t, headers.Get("Set-Cookie"), "__Host-"+sessionCookie+"=;")
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		status, _, headers = protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserPrefix+"/"+mine.ID, nil, nil)
		require.Equal(t, http.StatusSeeOther, status)
		require.Equal(t, browserPrefix+"/signin?operation="+mine.ID, headers.Get("Location"))
	})
	t.Run("refused browser steps are logged", func(t *testing.T) {
		logged := auditLog(t)
		sentinel := "refused-sentinel-value"
		stranger := f.open(t, f.request("refusal-stranger", "alice"))
		client := f.client(t)
		f.idp.mu.Lock()
		f.idp.subject = "editor"
		f.idp.mu.Unlock()
		status, _, _ := protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserPrefix+"/signin?operation="+stranger.ID, nil, nil)
		require.Equal(t, http.StatusForbidden, status)
		requireAudit(t, logged(stranger.ID, "refused-owner"), "signin", "editor")

		editor := f.open(t, f.request("refusal-editor", "editor"))
		client = f.client(t)
		f.login(t, client, f.standalone.URL, editor.ID, "editor")
		status, _, _ = protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserAPI+"/"+editor.ID, nil, readHeaders)
		require.Equal(t, http.StatusForbidden, status)
		requireAudit(t, logged(editor.ID, "refused"), "confirm", "editor")

		stored, err := f.service.store.read(t.Context(), editor.ID)
		require.NoError(t, err)
		input := Save{Version: stored.Version, Confirmation: stored.Confirmation, Values: map[string]json.RawMessage{"client_id": json.RawMessage(`"` + sentinel + `"`), "client_secret": json.RawMessage(`"` + sentinel + `"`), "file": json.RawMessage(`"` + sentinel + `"`)}}
		_, err = f.service.Save(t.Context(), stored.Person, f.idp.token(t, "editor", ""), editor.ID, input)
		require.ErrorIs(t, err, errSecretWriteDenied)
		requireAudit(t, logged(editor.ID, "refused"), "save", "editor")

		err = f.service.Cancel(t.Context(), stored.Person, editor.ID, "stale")
		require.ErrorIs(t, err, errOperationChanged)
		requireAudit(t, logged(editor.ID, "refused"), "cancel", "editor")

		for _, operation := range []string{stranger.ID, editor.ID} {
			for _, outcome := range []string{"refused", "refused-owner"} {
				for _, entry := range logged(operation, outcome) {
					require.NotContains(t, fmt.Sprint(entry), sentinel)
				}
			}
		}
	})
}

// requireAudit requires an audit line for the step with the person, naming the operation's
// manager, namespace and Secret.
func requireAudit(t *testing.T, entries []map[string]any, step, subject string) {
	t.Helper()
	for _, entry := range entries {
		if entry["step"] == step {
			require.Equal(t, subject, entry["person_subject"], entry)
			require.NotEmpty(t, entry["manager"], entry)
			require.Equal(t, "tenant", entry["namespace"], entry)
			require.NotEmpty(t, entry["secret"], entry)
			require.NotEmpty(t, entry["reason"], entry)
			return
		}
	}
	t.Fatalf("no audit line at %s in %v", step, entries)
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }
