package credential

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/dex"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-toolkit/health"
	sharedk8s "github.com/giantswarm/mcp-toolkit/k8s"
	"github.com/valkey-io/valkey-go"
	"golang.org/x/oauth2"
	"golang.org/x/time/rate"
	authenticationv1 "k8s.io/api/authentication/v1"
	"k8s.io/apiserver/pkg/authentication/user"
)

const browserPrefix = "/credentials"
const browserAPI = browserPrefix + "/api/v1/operations"
const managerAPI = "/v1/operations"
const sessionCookie = "credential-session"
const flowCookie = "credential-flow"
const requestHeader = "X-Credential-Request"

type BrowserConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	// ClaimMappings maps the person's ID token to the Kubernetes user their writes impersonate, as
	// the API server's OIDC authenticator maps it.
	ClaimMappings sharedk8s.ClaimMappings
	// ValkeyAddress is the host:port of Valkey. When set, the user name and password are read
	// from the files valkey-username and valkey-password in ValkeyCredentialsDirectory on every
	// new connection, and ValkeyURL is not used.
	ValkeyAddress              string
	ValkeyCredentialsDirectory string
	ValkeyTLS                  bool
	ValkeyURL                  string
	// ValkeyURLFile, when set, is read again for the user name and password of every new Valkey
	// connection, so a rotated password takes effect on reconnect without a restart. A changed
	// host or scheme in the file is ignored until the next start.
	ValkeyURLFile string
	EncryptionKey []byte
	RootCAs       *x509.CertPool
	ValkeyRootCAs *x509.CertPool
	SignInRate    rate.Limit
	SignInBurst   int
}

const (
	valkeyUsernameFile = "valkey-username"
	valkeyPasswordFile = "valkey-password"
)

type Browser struct {
	service       *Service
	providers     map[string]providers.JWKSProvider
	jwks          *oidc.JWKSClient
	cache         valkey.Client
	sealer        *security.Encryptor
	configuration BrowserConfig
	signIns       *rate.Limiter
	health        *health.Health
}

type browserFlow struct {
	Origin    string    `json:"origin"`
	State     string    `json:"state"`
	Verifier  string    `json:"verifier"`
	Nonce     string    `json:"nonce"`
	Operation string    `json:"operation"`
	Expires   time.Time `json:"expires"`
}

type sealedRecord struct {
	Key   string          `json:"key"`
	Value json.RawMessage `json:"value"`
}

type browserSession struct {
	Origin  string                    `json:"origin"`
	Person  Person                    `json:"person"`
	User    authenticationv1.UserInfo `json:"user"`
	CSRF    string                    `json:"csrf"`
	Expires time.Time                 `json:"expires"`
}

// user is the Kubernetes user the session's person writes as.
func (s browserSession) user() user.Info {
	return &user.DefaultInfo{Name: s.User.Username, Groups: s.User.Groups}
}

func NewBrowser(service *Service, configuration BrowserConfig) (*Browser, error) {
	if configuration.ClientID == "" || configuration.ClientSecret == "" || sharedk8s.ValidateClaimMappings(configuration.ClaimMappings) != nil {
		return nil, errMalformedRequest
	}
	sealer, err := security.NewEncryptor(configuration.EncryptionKey)
	if err != nil || !sealer.IsEnabled() {
		return nil, errMalformedRequest
	}
	options, err := valkeyOptions(configuration)
	if err != nil {
		return nil, err
	}
	if configuration.SignInRate <= 0 || configuration.SignInBurst < 1 {
		return nil, errMalformedRequest
	}
	cache, err := valkey.NewClient(options)
	if err != nil {
		return nil, fmt.Errorf("initialize browser session cache: %w", err)
	}
	browser := &Browser{service: service, configuration: configuration, cache: cache, sealer: sealer, signIns: rate.NewLimiter(configuration.SignInRate, configuration.SignInBurst), health: health.New(), providers: map[string]providers.JWKSProvider{}, jwks: oidc.NewJWKSClientWithOptions(oidc.JWKSClientOptions{AllowPrivateIP: true, RootCAs: configuration.RootCAs})}
	for _, origin := range []string{service.configuration.Origin} {
		provider, err := dex.NewProvider(&dex.Config{IssuerURL: configuration.Issuer, ClientID: configuration.ClientID, ClientSecret: configuration.ClientSecret, RedirectURL: origin + browserPrefix + "/callback", Scopes: []string{"openid", "profile", "email", "groups"}, RootCAs: configuration.RootCAs})
		if err != nil {
			cache.Close()
			return nil, fmt.Errorf("initialize browser identity provider: %w", err)
		}
		browser.providers[origin] = provider
	}
	browser.health.SetReady(true)
	return browser, nil
}

func (b *Browser) Close() { b.cache.Close() }

// valkeyOptions connects to ValkeyAddress with the credentials files when it is set, and to
// ValkeyURL otherwise.
func valkeyOptions(configuration BrowserConfig) (valkey.ClientOption, error) {
	var options valkey.ClientOption
	switch {
	case configuration.ValkeyAddress != "":
		if configuration.ValkeyCredentialsDirectory == "" {
			return valkey.ClientOption{}, errMalformedRequest
		}
		host, _, err := net.SplitHostPort(configuration.ValkeyAddress)
		if err != nil {
			return valkey.ClientOption{}, errMalformedRequest
		}
		options.InitAddress = []string{configuration.ValkeyAddress}
		options.AuthCredentialsFn = valkeyCredentialFiles(configuration.ValkeyCredentialsDirectory)
		if configuration.ValkeyTLS {
			options.TLSConfig = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
		}
	case configuration.ValkeyURL != "":
		parsed, err := valkey.ParseURL(configuration.ValkeyURL)
		if err != nil {
			return valkey.ClientOption{}, errMalformedRequest
		}
		options = parsed
		if configuration.ValkeyURLFile != "" {
			options.AuthCredentialsFn = valkeyCredentials(configuration.ValkeyURLFile)
		}
	default:
		return valkey.ClientOption{}, errMalformedRequest
	}
	options.DisableCache = true
	if configuration.ValkeyRootCAs != nil {
		if options.TLSConfig == nil {
			return valkey.ClientOption{}, errMalformedRequest
		}
		options.TLSConfig.RootCAs = configuration.ValkeyRootCAs
	}
	return options, nil
}

// valkeyCredentialFiles reads the user name and password from their files in directory for every
// new connection, so a rotated password takes effect on reconnect without a restart. Without a
// valkey-username file it reads them from valkey-url, whose host is not used.
func valkeyCredentialFiles(directory string) func(valkey.AuthCredentialsContext) (valkey.AuthCredentials, error) {
	fromURL := valkeyCredentials(filepath.Join(directory, "valkey-url"))
	return func(connection valkey.AuthCredentialsContext) (valkey.AuthCredentials, error) {
		root, err := os.OpenRoot(directory)
		if err != nil {
			return valkey.AuthCredentials{}, fmt.Errorf("read Valkey credentials: %w", err)
		}
		defer func() { _ = root.Close() }()
		username, err := root.ReadFile(valkeyUsernameFile)
		if errors.Is(err, fs.ErrNotExist) {
			return fromURL(connection)
		}
		if err != nil {
			return valkey.AuthCredentials{}, fmt.Errorf("read Valkey credentials: %w", err)
		}
		password, err := root.ReadFile(valkeyPasswordFile)
		if err != nil {
			return valkey.AuthCredentials{}, fmt.Errorf("read Valkey credentials: %w", err)
		}
		return valkey.AuthCredentials{Username: strings.TrimSpace(string(username)), Password: strings.TrimSpace(string(password))}, nil
	}
}

// valkeyCredentials reads the user name and password from the Valkey URL in name. Errors never
// carry the URL, which holds the password.
func valkeyCredentials(name string) func(valkey.AuthCredentialsContext) (valkey.AuthCredentials, error) {
	return func(valkey.AuthCredentialsContext) (valkey.AuthCredentials, error) {
		root, err := os.OpenRoot(filepath.Dir(name))
		if err != nil {
			return valkey.AuthCredentials{}, fmt.Errorf("read Valkey credentials: %w", err)
		}
		defer func() { _ = root.Close() }()
		raw, err := root.ReadFile(filepath.Base(name))
		if err != nil {
			return valkey.AuthCredentials{}, fmt.Errorf("read Valkey credentials: %w", err)
		}
		options, err := valkey.ParseURL(strings.TrimSpace(string(raw)))
		if err != nil {
			return valkey.AuthCredentials{}, errors.New("read Valkey credentials: the Valkey URL is invalid")
		}
		return valkey.AuthCredentials{Username: options.Username, Password: options.Password}, nil
	}
}

func randomToken() string {
	var raw [32]byte
	_, _ = rand.Read(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

// cookieScope names credential-api's cookies. Its host serves nothing else, so they are
// host-only (__Host-) for the whole host.
func (b *Browser) cookieScope(_ string, name string) (string, string) {
	return "__Host-" + name, "/"
}

func (b *Browser) newCookie(origin, name, value string, seconds int) *http.Cookie {
	name, path := b.cookieScope(origin, name)
	return &http.Cookie{Name: name, Value: value, Path: path, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: seconds}
}

func (b *Browser) cookie(writer http.ResponseWriter, origin, name, value string, seconds int) {
	http.SetCookie(writer, b.newCookie(origin, name, value, seconds))
}

func (b *Browser) readCookie(request *http.Request, origin, name string) (string, bool) {
	name, _ = b.cookieScope(origin, name)
	value, err := request.Cookie(name)
	if err != nil || value.Value == "" || len(value.Value) > 128 {
		return "", false
	}
	return value.Value, true
}

// validIDTokenClaims applies OIDC Core 3.1.3.7 steps 3 to 5 and 11 on a token whose signature,
// issuer and expiry the caller verified: credential-api's client ID is the only audience, so the
// token is for credential-api alone and no API server that trusts another client accepts it, and
// an azp, when present, names credential-api.
func validIDTokenClaims(claims *oidc.IDTokenClaims, clientID, nonce string) bool {
	if claims == nil || claims.Subject == "" || claims.Act != nil || nonce == "" || oidc.ValidateNonceClaim(claims.Nonce, nonce) != nil {
		return false
	}
	if len(claims.Audience) != 1 || claims.Audience[0] != clientID {
		return false
	}
	return claims.AuthorizedParty == "" || claims.AuthorizedParty == clientID
}

func (b *Browser) endSession(ctx context.Context, request *http.Request, origin string) *http.Cookie {
	if value, ok := b.readCookie(request, origin, sessionCookie); ok {
		_ = b.cache.Do(ctx, b.cache.B().Del().Key(cacheKey("session", origin, value)).Build()).Error()
	}
	return b.newCookie(origin, sessionCookie, "", -1)
}

// Drain makes readiness fail so the endpoints stop routing new requests before shutdown.
// Readiness is only this pod's own state: a Valkey outage answers 503 on the browser routes
// that need it instead of removing every replica, and the manager API keeps working.
func (b *Browser) Drain() { b.health.SetReady(false) }

func cacheKey(kind, origin, value string) string {
	return "credential-api:" + kind + ":" + digest([]string{origin, value})
}

func (b *Browser) keep(ctx context.Context, key string, value any, ttl time.Duration) error {
	body, err := json.Marshal(value)
	if err != nil {
		return errDependencyUnavailable
	}
	bound, err := json.Marshal(sealedRecord{Key: key, Value: body})
	if err != nil {
		return errDependencyUnavailable
	}
	encrypted, err := b.sealer.Encrypt(string(bound))
	if err != nil {
		return errDependencyUnavailable
	}
	if b.cache.Do(ctx, b.cache.B().Set().Key(key).Value(encrypted).ExSeconds(int64(ttl/time.Second)).Build()).Error() != nil {
		return errDependencyUnavailable
	}
	return nil
}

func (b *Browser) load(ctx context.Context, key string, value any, consume bool) error {
	var encrypted string
	var err error
	if consume {
		encrypted, err = b.cache.Do(ctx, b.cache.B().Getdel().Key(key).Build()).ToString()
	} else {
		encrypted, err = b.cache.Do(ctx, b.cache.B().Get().Key(key).Build()).ToString()
	}
	if valkey.IsValkeyNil(err) {
		return errNoSession
	}
	if err != nil {
		return errDependencyUnavailable
	}
	body, err := b.sealer.Decrypt(encrypted)
	var record sealedRecord
	if err != nil || json.Unmarshal([]byte(body), &record) != nil || record.Key != key || json.Unmarshal(record.Value, value) != nil {
		return errNoSession
	}
	return nil
}

func (b *Browser) session(request *http.Request, origin string) (*browserSession, error) {
	value, ok := b.readCookie(request, origin, sessionCookie)
	if !ok {
		return nil, errNoSession
	}
	var session browserSession
	if err := b.load(request.Context(), cacheKey("session", origin, value), &session, false); err != nil {
		return nil, err
	}
	if session.Origin != origin || session.Person.Issuer != b.configuration.Issuer || !time.Now().Before(session.Expires) || session.User.Username == "" {
		return nil, errNoSession
	}
	return &session, nil
}

func (b *Browser) signIn(writer http.ResponseWriter, request *http.Request, origin string) {
	query := request.URL.Query()
	operation := query.Get(operationKey)
	if len(query[operationKey]) != 1 || !validOperationID(operation) {
		writeNotice(writer, errMalformedRequest, noticeFor(errMalformedRequest))
		return
	}
	// The shared bucket guards the API server, so an operation the watch does not know never
	// spends it: random identifiers cannot lock people out.
	if !b.service.known(request.Context(), operation) {
		writeNotice(writer, errOperationGone, noticeFor(errOperationGone))
		return
	}
	if !b.signIns.Allow() {
		rateLimited(writer)
		return
	}
	if err := b.service.exists(request.Context(), operation); err != nil {
		writeNotice(writer, err, noticeFor(err))
		return
	}
	b.startFlow(writer, request, browserFlow{Origin: origin, Operation: operation})
}

func rateLimited(writer http.ResponseWriter) {
	writer.Header().Set("Retry-After", "1")
	writeNotice(writer, errRateLimited, noticeFor(errRateLimited))
}

func (b *Browser) startFlow(writer http.ResponseWriter, request *http.Request, flow browserFlow) {
	origin := flow.Origin
	flow.State, flow.Verifier, flow.Nonce, flow.Expires = randomToken(), oauth2.GenerateVerifier(), randomToken(), time.Now().Add(5*time.Minute)
	key := randomToken()
	if b.keep(request.Context(), cacheKey("flow", origin, key), flow, 5*time.Minute) != nil {
		writeNotice(writer, errDependencyUnavailable, noticeFor(errDependencyUnavailable))
		return
	}
	b.cookie(writer, origin, flowCookie, key, 300)
	location := b.providers[origin].AuthorizationURL(flow.State, oauth2.S256ChallengeFromVerifier(flow.Verifier), "S256", nil, &providers.AuthorizationURLOptions{Nonce: flow.Nonce})
	http.Redirect(writer, request, location, http.StatusFound)
}

func (b *Browser) callback(writer http.ResponseWriter, request *http.Request, origin string) {
	flowBinding, ok := b.readCookie(request, origin, flowCookie)
	if !ok {
		signIns.WithLabelValues("refused").Inc()
		writeNotice(writer, errNoSession, noticeFor(errNoSession))
		return
	}
	var flow browserFlow
	if err := b.load(request.Context(), cacheKey("flow", origin, flowBinding), &flow, true); err != nil {
		signIns.WithLabelValues("refused").Inc()
		writeNotice(writer, err, noticeFor(err))
		return
	}
	retry := func(err error) {
		n := noticeFor(err)
		n.SignIn = operationSignInPath(flow.Operation)
		writeNotice(writer, err, n)
	}
	if flow.Origin != origin || !time.Now().Before(flow.Expires) || subtle.ConstantTimeCompare([]byte(flow.State), []byte(request.URL.Query().Get("state"))) != 1 || request.URL.Query().Get("code") == "" || request.URL.Query().Has("error") {
		signIns.WithLabelValues("refused").Inc()
		retry(errNoSession)
		return
	}
	b.cookie(writer, origin, flowCookie, "", -1)
	provider := b.providers[origin]
	token, err := provider.ExchangeCode(request.Context(), request.URL.Query().Get("code"), flow.Verifier)
	if err != nil {
		b.service.refuse(request.Context(), nil, flow.Operation, Person{}, stepSignIn, refused(errNoSession, "sign-in code exchange failed"))
		retry(errNoSession)
		return
	}
	idToken, _ := token.Extra("id_token").(string)
	uri, err := provider.JWKSURI(request.Context())
	if err != nil {
		retry(errNoSession)
		return
	}
	claims, err := oidc.ValidateIDToken(request.Context(), idToken, b.jwks, uri, provider.IssuerURL(), []string{b.configuration.ClientID})
	if err != nil || !validIDTokenClaims(claims, b.configuration.ClientID, flow.Nonce) {
		signIns.WithLabelValues("refused").Inc()
		b.service.refuse(request.Context(), nil, flow.Operation, Person{}, stepSignIn, refused(errNoSession, "ID token failed validation"))
		retry(errNoSession)
		return
	}
	expires := time.Now().Add(lifetime)
	if claims.Expiry.Time().Before(expires) {
		expires = claims.Expiry.Time()
	}
	if !time.Now().Add(time.Second).Before(expires) {
		retry(errNoSession)
		return
	}
	person := Person{Issuer: claims.Issuer, Subject: claims.Subject}
	raw, err := oidc.ParseUnverifiedClaims(idToken)
	var info user.Info
	if err == nil {
		info, err = sharedk8s.UserFromClaims(b.configuration.ClaimMappings, raw)
	}
	if err != nil {
		signIns.WithLabelValues("refused").Inc()
		b.service.refuse(request.Context(), nil, flow.Operation, person, stepSignIn, refused(errTokenRejected, "sign-in maps to no Kubernetes user: "+err.Error()))
		retry(errTokenRejected)
		return
	}
	session := browserSession{Origin: origin, Person: person, User: authenticationv1.UserInfo{Username: info.GetName(), Groups: info.GetGroups()}, CSRF: randomToken(), Expires: expires}
	if _, err := b.service.owned(request.Context(), session.Person, flow.Operation); err != nil {
		b.service.refuse(request.Context(), nil, flow.Operation, session.Person, stepSignIn, err)
		if errors.Is(err, errSignInMismatch) {
			writeNotice(writer, err, otherLoginNotice(flow.Operation))
			return
		}
		writeNotice(writer, err, noticeFor(err))
		return
	}
	key := randomToken()
	if b.keep(request.Context(), cacheKey("session", origin, key), session, time.Until(expires)) != nil {
		retry(errDependencyUnavailable)
		return
	}
	b.cookie(writer, origin, sessionCookie, key, int(time.Until(expires)/time.Second))
	signIns.WithLabelValues("accepted").Inc()
	http.Redirect(writer, request, origin+browserPrefix+"/"+flow.Operation, http.StatusSeeOther)
}

func (b *Browser) origin(request *http.Request) (string, bool) {
	for origin := range b.providers {
		parsed, _ := url.Parse(origin)
		if request.Host == parsed.Host {
			return origin, true
		}
	}
	return "", false
}

func validWrite(request *http.Request, session *browserSession, origin string) bool {
	return request.Header.Get("Origin") == origin && subtle.ConstantTimeCompare([]byte(request.Header.Get("X-CSRF-Token")), []byte(session.CSRF)) == 1 && session.CSRF != "" && sameSite(request)
}

func sameSite(request *http.Request) bool {
	site := request.Header.Get("Sec-Fetch-Site")
	return site == "" || site == "same-origin"
}

// validRead admits only the page's own fetch: a cross-site link or form cannot set the header.
func validRead(request *http.Request) bool {
	return request.Header.Get(requestHeader) == "1" && sameSite(request)
}
