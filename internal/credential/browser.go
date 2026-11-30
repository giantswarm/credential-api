package credential

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/dex"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/valkey-io/valkey-go"
	"golang.org/x/oauth2"
	"golang.org/x/time/rate"
)

const browserPrefix = "/credential-api"
const sessionCookie = "credential-session"
const flowCookie = "credential-flow"
const requestHeader = "X-Credential-Request"

type BrowserConfig struct {
	Issuer             string
	ClientID           string
	ClientSecret       string
	KubernetesAudience string
	ValkeyURL          string
	EncryptionKey      []byte
	RootCAs            *x509.CertPool
	ValkeyRootCAs      *x509.CertPool
	SignInRate         rate.Limit
	SignInBurst        int
}

type Browser struct {
	service       *Service
	providers     map[string]providers.JWKSProvider
	jwks          *oidc.JWKSClient
	cache         valkey.Client
	sealer        *security.Encryptor
	configuration BrowserConfig
	signIns       *rate.Limiter
	draining      atomic.Bool
}

type browserFlow struct {
	Origin    string    `json:"origin"`
	State     string    `json:"state"`
	Verifier  string    `json:"verifier"`
	Nonce     string    `json:"nonce"`
	Operation string    `json:"operation"`
	Return    string    `json:"return,omitempty"`
	Expires   time.Time `json:"expires"`
}

type sealedRecord struct {
	Key   string          `json:"key"`
	Value json.RawMessage `json:"value"`
}

type browserSession struct {
	Origin  string    `json:"origin"`
	Person  Person    `json:"person"`
	Token   string    `json:"token"`
	CSRF    string    `json:"csrf"`
	Expires time.Time `json:"expires"`
}

func NewBrowser(service *Service, configuration BrowserConfig) (*Browser, error) {
	if configuration.ClientID == "" || configuration.ClientSecret == "" || configuration.KubernetesAudience == "" || configuration.ValkeyURL == "" {
		return nil, errInvalid
	}
	sealer, err := security.NewEncryptor(configuration.EncryptionKey)
	if err != nil || !sealer.IsEnabled() {
		return nil, errInvalid
	}
	options, err := valkey.ParseURL(configuration.ValkeyURL)
	if err != nil {
		return nil, errInvalid
	}
	options.DisableCache = true
	if configuration.ValkeyRootCAs != nil {
		if options.TLSConfig == nil {
			return nil, errInvalid
		}
		options.TLSConfig.RootCAs = configuration.ValkeyRootCAs
	}
	if configuration.SignInRate <= 0 || configuration.SignInBurst < 1 {
		return nil, errInvalid
	}
	cache, err := valkey.NewClient(options)
	if err != nil {
		return nil, fmt.Errorf("initialize browser session cache: %w", err)
	}
	browser := &Browser{service: service, configuration: configuration, cache: cache, sealer: sealer, signIns: rate.NewLimiter(configuration.SignInRate, configuration.SignInBurst), providers: map[string]providers.JWKSProvider{}, jwks: oidc.NewJWKSClientWithOptions(oidc.JWKSClientOptions{AllowPrivateIP: true, RootCAs: configuration.RootCAs})}
	for _, origin := range []string{service.configuration.Origin, service.configuration.PortalOrigin} {
		if origin == "" {
			continue
		}
		provider, err := dex.NewProvider(&dex.Config{IssuerURL: configuration.Issuer, ClientID: configuration.ClientID, ClientSecret: configuration.ClientSecret, RedirectURL: origin + browserPrefix + "/callback", Scopes: []string{"openid", "profile", "email", "groups", "audience:server:client_id:" + configuration.KubernetesAudience}, RootCAs: configuration.RootCAs})
		if err != nil {
			cache.Close()
			return nil, fmt.Errorf("initialize browser identity provider: %w", err)
		}
		browser.providers[origin] = provider
	}
	return browser, nil
}

func (b *Browser) Close() { b.cache.Close() }

func randomToken() string {
	var raw [32]byte
	_, _ = rand.Read(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

// cookieScope keeps credential-api's cookies to its own paths. The standalone host belongs to
// credential-api alone, so its cookies are host-wide (__Host-). The portal host is shared with the
// portal, so there they are limited to the credential-api prefix and never reach the portal.
func (b *Browser) cookieScope(origin, name string) (string, string) {
	if origin == b.service.configuration.PortalOrigin {
		return "__Secure-" + name, browserPrefix
	}
	return "__Host-" + name, "/"
}

func (b *Browser) cookie(writer http.ResponseWriter, origin, name, value string, seconds int) {
	name, path := b.cookieScope(origin, name)
	http.SetCookie(writer, &http.Cookie{Name: name, Value: value, Path: path, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: seconds})
}

func (b *Browser) readCookie(request *http.Request, origin, name string) (string, bool) {
	name, _ = b.cookieScope(origin, name)
	value, err := request.Cookie(name)
	if err != nil || value.Value == "" || len(value.Value) > 128 {
		return "", false
	}
	return value.Value, true
}

// pagePath is where the standalone page lives on an origin; on the portal it stays under the
// credential-api prefix so the path-scoped session cookie reaches it.
func (b *Browser) pagePath(origin, id string) string {
	if origin == b.service.configuration.PortalOrigin {
		return browserPrefix + "/credentials/" + id
	}
	return "/credentials/" + id
}

// validReturn accepts a path on the portal origin to resume the portal's form after sign-in.
func validReturn(raw string) bool {
	if len(raw) > 2048 || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.ContainsAny(raw, "\\\x00\r\n\t") {
		return false
	}
	parsed, err := url.Parse(raw)
	return err == nil && parsed.Scheme == "" && parsed.Host == "" && parsed.User == nil && parsed.Opaque == "" && parsed.Fragment == ""
}

// validIDTokenClaims applies OIDC Core 3.1.3.7 steps 3 to 5 and 11 on a token whose signature,
// issuer and expiry the caller verified: credential-api's client ID and the Kubernetes audience
// are both required, no other audience is trusted, and azp must name credential-api.
func validIDTokenClaims(claims *oidc.IDTokenClaims, clientID, kubernetesAudience, nonce string) bool {
	if claims == nil || claims.Subject == "" || claims.Act != nil || nonce == "" || oidc.ValidateNonceClaim(claims.Nonce, nonce) != nil {
		return false
	}
	audience := []string(claims.Audience)
	if !slices.Contains(audience, clientID) || !slices.Contains(audience, kubernetesAudience) {
		return false
	}
	for _, value := range audience {
		if value != clientID && value != kubernetesAudience {
			return false
		}
	}
	return claims.AuthorizedParty == clientID
}

func (b *Browser) endSession(writer http.ResponseWriter, request *http.Request, origin string) {
	if value, ok := b.readCookie(request, origin, sessionCookie); ok {
		_ = b.cache.Do(request.Context(), b.cache.B().Del().Key(cacheKey("session", origin, value)).Build()).Error()
	}
	b.cookie(writer, origin, sessionCookie, "", -1)
}

// Drain makes readiness fail so the endpoints stop routing new requests before shutdown.
func (b *Browser) Drain() { b.draining.Store(true) }

func (b *Browser) ready(ctx context.Context) bool {
	if b.draining.Load() {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return b.cache.Do(ctx, b.cache.B().Ping().Build()).Error() == nil
}

func cacheKey(kind, origin, value string) string {
	return "credential-api:" + kind + ":" + digest([]string{origin, value})
}

func (b *Browser) keep(ctx context.Context, key string, value any, ttl time.Duration) error {
	body, err := json.Marshal(value)
	if err != nil {
		return errUnavailable
	}
	bound, err := json.Marshal(sealedRecord{Key: key, Value: body})
	if err != nil {
		return errUnavailable
	}
	encrypted, err := b.sealer.Encrypt(string(bound))
	if err != nil {
		return errUnavailable
	}
	if b.cache.Do(ctx, b.cache.B().Set().Key(key).Value(encrypted).ExSeconds(int64(ttl/time.Second)).Build()).Error() != nil {
		return errUnavailable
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
	if err != nil {
		return errOwner
	}
	body, err := b.sealer.Decrypt(encrypted)
	var record sealedRecord
	if err != nil || json.Unmarshal([]byte(body), &record) != nil || record.Key != key || json.Unmarshal(record.Value, value) != nil {
		return errOwner
	}
	return nil
}

func (b *Browser) session(request *http.Request, origin string) (*browserSession, error) {
	value, ok := b.readCookie(request, origin, sessionCookie)
	if !ok {
		return nil, errOwner
	}
	var session browserSession
	if b.load(request.Context(), cacheKey("session", origin, value), &session, false) != nil || session.Origin != origin || session.Person.Issuer != b.configuration.Issuer || !time.Now().Before(session.Expires) || session.Token == "" {
		return nil, errOwner
	}
	return &session, nil
}

func (b *Browser) signIn(writer http.ResponseWriter, request *http.Request, origin string) {
	operation := request.URL.Query().Get("operation")
	if len(operation) != 48 {
		respondError(writer, errInvalid)
		return
	}
	target := request.URL.Query().Get("return")
	if request.URL.Query().Has("return") && (origin != b.service.configuration.PortalOrigin || !validReturn(target)) {
		respondError(writer, errInvalid)
		return
	}
	if !b.signIns.Allow() {
		respondError(writer, errLimited)
		return
	}
	if _, err := b.service.store.read(request.Context(), operation); err != nil {
		respondError(writer, err)
		return
	}
	flow := browserFlow{Origin: origin, State: randomToken(), Verifier: oauth2.GenerateVerifier(), Nonce: randomToken(), Operation: operation, Return: target, Expires: time.Now().Add(5 * time.Minute)}
	key := randomToken()
	if b.keep(request.Context(), cacheKey("flow", origin, key), flow, 5*time.Minute) != nil {
		respondError(writer, errUnavailable)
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
		respondError(writer, errOwner)
		return
	}
	var flow browserFlow
	if b.load(request.Context(), cacheKey("flow", origin, flowBinding), &flow, true) != nil || flow.Origin != origin || !time.Now().Before(flow.Expires) || subtle.ConstantTimeCompare([]byte(flow.State), []byte(request.URL.Query().Get("state"))) != 1 || request.URL.Query().Get("code") == "" || request.URL.Query().Has("error") {
		signIns.WithLabelValues("refused").Inc()
		respondError(writer, errOwner)
		return
	}
	b.cookie(writer, origin, flowCookie, "", -1)
	provider := b.providers[origin]
	token, err := provider.ExchangeCode(request.Context(), request.URL.Query().Get("code"), flow.Verifier)
	if err != nil {
		respondError(writer, errOwner)
		return
	}
	idToken, _ := token.Extra("id_token").(string)
	uri, err := provider.JWKSURI(request.Context())
	if err != nil {
		respondError(writer, errOwner)
		return
	}
	claims, err := oidc.ValidateIDToken(request.Context(), idToken, b.jwks, uri, provider.IssuerURL(), []string{b.configuration.ClientID, b.configuration.KubernetesAudience})
	if err != nil || !validIDTokenClaims(claims, b.configuration.ClientID, b.configuration.KubernetesAudience, flow.Nonce) {
		signIns.WithLabelValues("refused").Inc()
		respondError(writer, errOwner)
		return
	}
	expires := time.Now().Add(lifetime)
	if claims.Expiry.Time().Before(expires) {
		expires = claims.Expiry.Time()
	}
	if !time.Now().Add(time.Second).Before(expires) {
		respondError(writer, errOwner)
		return
	}
	session := browserSession{Origin: origin, Person: Person{Issuer: claims.Issuer, Subject: claims.Subject}, Token: idToken, CSRF: randomToken(), Expires: expires}
	if _, err := b.service.owned(request.Context(), session.Person, flow.Operation); err != nil {
		respondError(writer, err)
		return
	}
	key := randomToken()
	if b.keep(request.Context(), cacheKey("session", origin, key), session, time.Until(expires)) != nil {
		respondError(writer, errUnavailable)
		return
	}
	b.cookie(writer, origin, sessionCookie, key, int(time.Until(expires)/time.Second))
	signIns.WithLabelValues("accepted").Inc()
	location := origin + b.pagePath(origin, flow.Operation)
	if flow.Return != "" {
		location = origin + flow.Return
	}
	http.Redirect(writer, request, location, http.StatusSeeOther)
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

func jsonContent(request *http.Request) bool {
	return strings.Split(request.Header.Get("Content-Type"), ";")[0] == "application/json"
}
