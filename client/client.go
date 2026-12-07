// Package client calls credential-api's manager API: open an operation for a person, read its
// status and, in commit mode, fetch the encrypted file and acknowledge receipt once the pull request that
// carries it is open. It depends on the standard library only.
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

// ErrNotFound is the answer for an operation or file the manager cannot have: unknown, another
// manager's, expired, or a file that is acknowledged or not waiting.
var ErrNotFound = errors.New("credential-api: not found")

// ErrNamespaceNotServed is the refusal of an operation in a namespace the installation's namespace
// selector does not select, that does not exist or that is being deleted.
var ErrNamespaceNotServed = errors.New("credential-api: namespace not served")

// ErrDestinationListMissing is the refusal of an operation in a served namespace without its
// destination list, which the platform must create first.
var ErrDestinationListMissing = errors.New("credential-api: destination list missing")

// ErrDestinationListFull is the refusal of a save whose entry, or the namespace's list, would
// exceed its size limit.
var ErrDestinationListFull = errors.New("credential-api: destination list full")

const (
	namespaceNotServedType     = "https://github.com/giantswarm/credential-api/blob/main/docs/api.md#namespace-not-served"
	destinationListMissingType = "https://github.com/giantswarm/credential-api/blob/main/docs/api.md#destination-list-missing"
	destinationListFullType    = "https://github.com/giantswarm/credential-api/blob/main/docs/api.md#destination-list-full"
)

// Error is a refusal, from the API's RFC 9457 problem details. Type is empty for about:blank.
type Error struct {
	Status int
	Type   string
	Detail string
}

func (e *Error) Error() string { return fmt.Sprintf("credential-api: %d: %s", e.Status, e.Detail) }

// Is makes a 404 match ErrNotFound and each problem type credential-api defines match its error.
func (e *Error) Is(target error) bool {
	switch target {
	case ErrNotFound:
		return e.Status == http.StatusNotFound
	case ErrNamespaceNotServed:
		return e.Type == namespaceNotServedType
	case ErrDestinationListMissing:
		return e.Type == destinationListMissingType
	case ErrDestinationListFull:
		return e.Type == destinationListFullType
	}
	return false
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

// maxResponse bounds a response body; an encrypted file is at most 1 MiB.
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
	body, err := json.Marshal(request) // #nosec G117 -- The secret field is the Secret's name, not a value.
	if err != nil {
		return status, fmt.Errorf("credential-api: encode request: %w", err)
	}
	err = c.do(ctx, http.MethodPost, "/v1/operations", body, []int{http.StatusCreated, http.StatusOK}, &status, "")
	return status, err
}

// Status reads an operation the manager opened.
func (c *Client) Status(ctx context.Context, id string) (Status, error) {
	var status Status
	err := c.do(ctx, http.MethodGet, operationPath(id), nil, []int{http.StatusOK}, &status, "")
	return status, err
}

// FetchFile returns a complete commit operation's encrypted file, a SOPS-encrypted v1 Secret ready
// to commit, with its strong ETag. It may be fetched again until AcknowledgeFile or expiry.
func (c *Client) FetchFile(ctx context.Context, id string) (*File, error) {
	var file File
	err := c.do(ctx, http.MethodGet, operationPath(id)+"/file", nil, []int{http.StatusOK}, &file, "")
	if err != nil {
		return nil, err
	}
	if file.ETag == "" {
		return nil, errors.New("credential-api: file response has no ETag")
	}
	return &file, nil
}

// File is a SOPS-encrypted Secret and the strong HTTP validator for acknowledging that file.
type File struct {
	Content []byte
	ETag    string
}

// AcknowledgeFile reports that the manager no longer needs the encrypted file because its pull
// request is open. etag must identify the file used in that pull request. The file is deleted;
// acknowledging the same file again succeeds. A stale ETag returns HTTP 412.
func (c *Client) AcknowledgeFile(ctx context.Context, id, etag string) error {
	return c.do(ctx, http.MethodDelete, operationPath(id)+"/file", nil, []int{http.StatusNoContent}, nil, etag)
}

func operationPath(id string) string { return "/v1/operations/" + url.PathEscape(id) }

// do sends one request. responseBody is a *File for ciphertext and its ETag, a JSON value, or nil.
func (c *Client) do(ctx context.Context, method, path string, body []byte, expected []int, responseBody any, ifMatch string) error {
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
	if ifMatch != "" {
		request.Header.Set("If-Match", ifMatch)
	}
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
			Type   string `json:"type"`
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(raw, &problem)
		if problem.Type == "about:blank" {
			problem.Type = ""
		}
		return &Error{Status: response.StatusCode, Type: problem.Type, Detail: problem.Detail}
	}
	switch target := responseBody.(type) {
	case nil:
		return nil
	case *File:
		target.Content, target.ETag = raw, response.Header.Get("ETag")
		return nil
	default:
		if err := json.Unmarshal(raw, target); err != nil {
			return fmt.Errorf("credential-api: decode response: %w", err)
		}
		return nil
	}
}
