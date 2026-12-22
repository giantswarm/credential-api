package credential

import (
	"crypto/x509"
	"fmt"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/dex"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-toolkit/health"
	"github.com/valkey-io/valkey-go"
	"golang.org/x/time/rate"

	sharedk8s "github.com/giantswarm/mcp-toolkit/k8s"
)

type ServerConfig struct {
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

// Server serves the page with its API and the manager API over HTTP, each with its own handler.
type Server struct {
	service       *Service
	providers     map[string]providers.JWKSProvider
	jwks          *oidc.JWKSClient
	cache         valkey.Client
	sealer        *security.Encryptor
	configuration ServerConfig
	signIns       *rate.Limiter
	health        *health.Health
}

func NewServer(service *Service, configuration ServerConfig) (*Server, error) {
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
	server := &Server{service: service, configuration: configuration, cache: cache, sealer: sealer, signIns: rate.NewLimiter(configuration.SignInRate, configuration.SignInBurst), health: health.New(), providers: map[string]providers.JWKSProvider{}, jwks: oidc.NewJWKSClientWithOptions(oidc.JWKSClientOptions{AllowPrivateIP: true, RootCAs: configuration.RootCAs})}
	for _, origin := range []string{service.configuration.Origin} {
		provider, err := dex.NewProvider(&dex.Config{IssuerURL: configuration.Issuer, ClientID: configuration.ClientID, ClientSecret: configuration.ClientSecret, RedirectURL: origin + browserPrefix + "/callback", Scopes: []string{"openid", "profile", "email", "groups"}, RootCAs: configuration.RootCAs})
		if err != nil {
			cache.Close()
			return nil, fmt.Errorf("initialize browser identity provider: %w", err)
		}
		server.providers[origin] = provider
	}
	server.health.SetReady(true)
	return server, nil
}

func (s *Server) Close() { s.cache.Close() }

// Drain makes readiness fail so the endpoints stop routing new requests before shutdown.
// Readiness is only this pod's own state: a Valkey outage answers 503 on the browser routes
// that need it instead of removing every replica, and the manager API keeps working.
func (s *Server) Drain() { s.health.SetReady(false) }
