package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-toolkit/httpx"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/time/rate"
	"k8s.io/client-go/rest"

	"github.com/giantswarm/credential-api/internal/credential"
)

type configuration struct {
	Service            credential.Config `json:"service"`
	Issuer             string            `json:"issuer"`
	ClientID           string            `json:"clientId"`
	KubernetesAudience string            `json:"kubernetesAudience"`
	CleanupInterval    string            `json:"cleanupInterval"`
	IssuerCAFile       string            `json:"issuerCaFile"`
	ValkeyCAFile       string            `json:"valkeyCaFile"`
	ValkeyAddress      string            `json:"valkeyAddress"`
	ValkeyTLS          bool              `json:"valkeyTls"`
	AuditRetention     string            `json:"auditRetention"`
	SignInRate         float64           `json:"signInRate"`
	SignInBurst        int               `json:"signInBurst"`
}

const (
	drainDelay      = 15 * time.Second
	shutdownTimeout = 45 * time.Second
)

func main() {
	configurationFile := flag.String("config", "/etc/credential-api/config.json", "Service configuration file")
	secretDirectory := flag.String("secret-directory", "/etc/credential-api/secrets", "OAuth and session secret directory")
	address := flag.String("listen", ":8080", "HTTP listen address")
	metricsAddress := flag.String("metrics-listen", ":9090", "Metrics listen address")
	flag.Parse()
	if err := run(*configurationFile, *secretDirectory, *address, *metricsAddress); err != nil {
		slog.Error("credential service stopped", "error", err)
		os.Exit(1)
	}
}

func certificatePool(file, description string) (*x509.CertPool, error) {
	if file == "" {
		return nil, nil
	}
	certificate, err := readRuntimeFile(file)
	if err != nil {
		return nil, fmt.Errorf("read %s CA: %w", description, err)
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM(certificate) {
		return nil, fmt.Errorf("%s CA is invalid", description)
	}
	return roots, nil
}

// derive gives operation identifiers a key of their own instead of reusing the session
// encryption key.
func derive(key []byte, purpose string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(purpose))
	return mac.Sum(nil)
}

func run(configurationFile, secretDirectory, address, metricsAddress string) error {
	body, err := readRuntimeFile(configurationFile)
	if err != nil {
		return err
	}
	var configuration configuration
	if err := json.Unmarshal(body, &configuration); err != nil {
		return err
	}
	clientSecret, err := readRuntimeFile(filepath.Join(secretDirectory, "client-secret"))
	if err != nil {
		return err
	}
	sessionKey, err := readRuntimeFile(filepath.Join(secretDirectory, "session-key"))
	if err != nil {
		return err
	}
	key, err := security.DecodeKey(strings.TrimSpace(string(sessionKey)))
	if err != nil {
		return err
	}
	var valkeyURL []byte
	if configuration.ValkeyAddress == "" {
		valkeyURL, err = readRuntimeFile(filepath.Join(secretDirectory, "valkey-url"))
		if err != nil {
			return err
		}
	}
	interval, err := time.ParseDuration(configuration.CleanupInterval)
	if err != nil || interval < time.Second || interval > time.Minute {
		return errors.New("cleanup interval must be between one second and one minute")
	}
	configuration.Service.AuditRetention, err = time.ParseDuration(configuration.AuditRetention)
	if err != nil {
		return fmt.Errorf("audit retention: %w", err)
	}
	configuration.Service.IdentifierKey = derive(key, "credential-api operation identifier v1")
	base, err := rest.InClusterConfig()
	if err != nil {
		return err
	}
	service, err := credential.New(configuration.Service, base)
	if err != nil {
		return err
	}
	roots, err := certificatePool(configuration.IssuerCAFile, "identity provider")
	if err != nil {
		return err
	}
	valkeyRoots, err := certificatePool(configuration.ValkeyCAFile, "Valkey")
	if err != nil {
		return err
	}
	browser, err := credential.NewBrowser(service, credential.BrowserConfig{Issuer: configuration.Issuer, ClientID: configuration.ClientID, ClientSecret: strings.TrimSpace(string(clientSecret)), KubernetesAudience: configuration.KubernetesAudience, ValkeyAddress: configuration.ValkeyAddress, ValkeyCredentialsDirectory: secretDirectory, ValkeyTLS: configuration.ValkeyTLS, ValkeyURL: strings.TrimSpace(string(valkeyURL)), ValkeyURLFile: filepath.Join(secretDirectory, "valkey-url"), EncryptionKey: key, RootCAs: roots, ValkeyRootCAs: valkeyRoots, SignInRate: rate.Limit(configuration.SignInRate), SignInBurst: configuration.SignInBurst})
	if err != nil {
		return err
	}
	defer browser.Close()
	registry := prometheus.NewRegistry()
	registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	registry.MustRegister(credential.Collectors()...)
	metrics := http.NewServeMux()
	metrics.Handle("GET /metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
	metricsServer := &http.Server{Addr: metricsAddress, Handler: metrics, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 30 * time.Second}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	go service.Run(ctx, interval)
	server := &http.Server{Addr: address, Handler: browser.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 32 * 1024}
	// Readiness fails first so endpoints stop routing here, then both listeners drain.
	serving, stopServing := context.WithCancel(context.Background())
	defer stopServing()
	go func() {
		<-ctx.Done()
		browser.Drain()
		time.Sleep(drainDelay)
		stopServing()
	}()
	go func() {
		if err := httpx.Run(serving, metricsServer, shutdownTimeout); err != nil {
			slog.Error("metrics server stopped", "error", err)
		}
	}()
	slog.Info("credential service listening", "address", address, "metrics", metricsAddress)
	return httpx.Run(serving, server, shutdownTimeout)
}

func readRuntimeFile(name string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(name))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile(filepath.Base(name))
}
