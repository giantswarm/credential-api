// Package client calls credential-api's manager API: open an operation for a person and read its
// status, which in commit mode carries the encrypted file once the person saved. It depends on
// the standard library only.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

// ErrNotFound is the answer for an operation the manager cannot have: unknown, another manager's
// or expired.
var ErrNotFound = errors.New("credential-api: not found")

// Error is a refusal, from the API's RFC 9457 problem details.
type Error struct {
	Status int
	Detail string
}

func (e *Error) Error() string { return fmt.Sprintf("credential-api: %d: %s", e.Status, e.Detail) }

// Is makes a 404 match ErrNotFound.
func (e *Error) Is(target error) bool {
	return target == ErrNotFound && e.Status == http.StatusNotFound
}

// TokenSource returns the manager's ServiceAccount token for credential-api's audience.
type TokenSource func(ctx context.Context) (string, error)

// TokenFile reads the token from a projected ServiceAccount token file on every call, so a token
// the kubelet rotated is used.
func TokenFile(path string) TokenSource {
	return func(context.Context) (string, error) {
		token, err := os.ReadFile(path) // #nosec G304 -- The path is the caller's token file.
		if err != nil {
			return "", fmt.Errorf("credential-api: read token: %w", err)
		}
		return strings.TrimSpace(string(token)), nil
	}
}

// maxResponse bounds a response body; the encrypted file a status carries is below 1 MiB.
const maxResponse = 2 << 20

// Client calls one credential-api, normally its in-cluster Service.
type Client struct {
	baseURL     *url.URL
	tokenSource TokenSource
	httpClient  *http.Client
}

// New returns a client for the API at baseURL. Redirects are refused to keep the ServiceAccount
// token at the configured API. A nil httpClient uses a 30-second timeout.
func New(baseURL string, tokenSource TokenSource, httpClient *http.Client) (*Client, error) {
	base, err := url.Parse(strings.TrimSuffix(baseURL, "/"))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" || base.User != nil || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" || tokenSource == nil {
		return nil, fmt.Errorf("credential-api: invalid base URL or no token source")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	apiClient := *httpClient
	apiClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{baseURL: base, tokenSource: tokenSource, httpClient: &apiClient}, nil
}

// Open opens an operation, or returns the existing one for the same request.
func (c *Client) Open(ctx context.Context, request Request) (Status, error) {
	var status Status
	body, err := json.Marshal(request) // #nosec G117 -- The request carries the Secret's name, never a value.
	if err != nil {
		return status, fmt.Errorf("credential-api: encode request: %w", err)
	}
	err = c.do(ctx, http.MethodPost, "/v1/operations", body, []int{http.StatusCreated, http.StatusOK}, &status)
	return status, err
}

// Status reads an operation the manager opened. A complete commit operation's status carries the
// encrypted file in File, on every call, so a retried call after a lost answer gets the same file.
func (c *Client) Status(ctx context.Context, id string) (Status, error) {
	var status Status
	err := c.do(ctx, http.MethodGet, "/v1/operations/"+url.PathEscape(id), nil, []int{http.StatusOK}, &status)
	return status, err
}

// do sends one request and decodes the JSON answer into responseBody.
func (c *Client) do(ctx context.Context, method, path string, body []byte, expected []int, responseBody any) error {
	token, err := c.tokenSource(ctx)
	if err != nil {
		return err
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.baseURL.JoinPath(path).String(), reader)
	if err != nil {
		return fmt.Errorf("credential-api: %w", err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("credential-api: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if err != nil {
		return fmt.Errorf("credential-api: read response: %w", err)
	}
	if len(raw) > maxResponse {
		return fmt.Errorf("credential-api: response above %d bytes", maxResponse)
	}
	if !slices.Contains(expected, response.StatusCode) {
		var problem struct {
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(raw, &problem)
		return &Error{Status: response.StatusCode, Detail: problem.Detail}
	}
	if err := json.Unmarshal(raw, responseBody); err != nil {
		return fmt.Errorf("credential-api: decode response: %w", err)
	}
	return nil
}
