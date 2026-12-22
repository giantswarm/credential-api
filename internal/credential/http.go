package credential

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/giantswarm/mcp-toolkit/httpx"
	"github.com/giantswarm/mcp-toolkit/openapi"
)

// APIVersion is the version of the HTTP contract in the OpenAPI document.
const APIVersion = "v1"

type contextKey int

const (
	managerKey contextKey = iota
	browserKey
)

// browserCall is what the browser middlewares resolve before a handler runs.
type browserCall struct {
	origin  string
	request *http.Request
	session *browserSession
	huma    huma.Context
}

func problem(err error) (int, string) {
	status := http.StatusServiceUnavailable
	is := func(targets ...error) bool {
		return slices.ContainsFunc(targets, func(target error) bool { return errors.Is(err, target) })
	}
	switch {
	case is(errMalformedRequest, errContentMismatch, errUnsupportedMode, errFileTooLarge):
		status = http.StatusBadRequest
	case is(errManagerUnauthenticated):
		status = http.StatusUnauthorized
	case is(errNoSession, errCrossSiteRequest, errSignInMismatch, errTokenRejected, errManagerRefused, errSecretWriteDenied):
		status = http.StatusForbidden
	case is(errOperationGone):
		status = http.StatusNotFound
	case is(errOperationChanged, errOutcomeUncertain, errSecretExists, errSecretMissing):
		status = http.StatusConflict
	case is(errRateLimited):
		status = http.StatusTooManyRequests
	default:
		err = errDependencyUnavailable
	}
	requestErrors.WithLabelValues(strconv.Itoa(status)).Inc()
	if is(errSecretWriteDenied) {
		return status, "Ask an admin: your sign-in cannot write this Secret, so an admin must start setup with their own sign-in"
	}
	return status, err.Error()
}

// details is err as RFC 9457 problem details of type about:blank, titled with the status text.
func details(err error) (int, string, string) {
	status, detail := problem(err)
	return status, http.StatusText(status), detail
}

// respondError writes err as RFC 9457 problem details, the format the API's own errors use.
func respondError(writer http.ResponseWriter, err error) {
	status, title, detail := details(err)
	httpx.WriteProblem(writer, httpx.Problem{Title: title, Status: status, Detail: detail})
}

func apiError(err error) error {
	status, title, detail := details(err)
	return &huma.ErrorModel{Title: title, Status: status, Detail: detail}
}

// bearerChallenge is the RFC 6750 section 3 challenge of a refused manager token: without a token
// only the scheme, otherwise invalid_token.
func bearerChallenge(token string) string {
	if token == "" {
		return `Bearer realm="credential-api"`
	}
	return `Bearer realm="credential-api", error="invalid_token"`
}

// browserError ends the session when signing in again is the way forward, so a reload offers
// the sign-in instead of repeating the refusal until the session expires.
func (b *Browser) browserError(call *browserCall, err error) error {
	if errors.Is(err, errSignInMismatch) || errors.Is(err, errTokenRejected) {
		call.huma.AppendHeader("Set-Cookie", b.endSession(call.request.Context(), call.request, call.origin).String())
	}
	return apiError(err)
}

type operationPath struct {
	ID string `path:"id" doc:"Operation ID."`
}

type statusOutput struct {
	Body *Status
}

type confirmationOutput struct {
	Body struct {
		Operation *Confirmation `json:"operation"`
		CSRF      string        `json:"csrf" doc:"Send back as X-CSRF-Token on save and cancel."`
	}
}

type openOutput struct {
	Status   int
	Location string `header:"Location" doc:"The operation's URL on this API."`
	Body     *Status
}

type openInput struct {
	Body Create
}

type saveInput struct {
	ID   string `path:"id" doc:"Operation ID."`
	Body Save
}

type cancelInput struct {
	ID   string `path:"id" doc:"Operation ID."`
	Body struct {
		Version string `json:"version" doc:"The version from the confirmation."`
	}
}

type cancelOutput struct {
	Body struct {
		Conditions []Condition `json:"conditions" doc:"The Denied condition of the cancelled operation."`
	}
}

type scriptOutput struct {
	ContentType string `header:"Content-Type"`
	Body        []byte
}

const javascriptContent = "text/javascript"

var (
	inHeader        = "header"
	managerTags     = []string{"manager"}
	browserTags     = []string{"browser"}
	managerSecurity = []map[string][]string{{"managerToken": {}}}
	browserSecurity = []map[string][]string{{"browserSession": {}}}
	csrfParameters  = []*huma.Param{
		{Name: "Origin", In: inHeader, Required: true, Description: "The exact origin of the host serving the page.", Schema: &huma.Schema{Type: huma.TypeString}},
		{Name: "X-CSRF-Token", In: inHeader, Required: true, Description: "The csrf value from the confirmation.", Schema: &huma.Schema{Type: huma.TypeString}},
	}
	htmlContent    = map[string]*huma.MediaType{"text/html": {}}
	readParameters = []*huma.Param{
		{Name: requestHeader, In: inHeader, Required: true, Description: "Must be 1. Cross-site requests (Sec-Fetch-Site) are refused.", Schema: &huma.Schema{Type: huma.TypeString, Enum: []any{"1"}}},
	}
)

func redirect(description string) *huma.Response {
	return &huma.Response{Description: description, Headers: map[string]*huma.Param{"Location": {Schema: &huma.Schema{Type: huma.TypeString}}}}
}

// raw hands an operation's response to a handler written against net/http, for redirects and
// pages that are not JSON.
func raw(handle func(http.ResponseWriter, *http.Request)) *huma.StreamResponse {
	return &huma.StreamResponse{Body: func(ctx huma.Context) {
		request, writer := humago.Unwrap(ctx)
		handle(writer, request)
	}}
}

// API registers every operation on mux and returns the API that describes them.
func (b *Browser) API(mux *http.ServeMux) huma.API {
	api := newAPI(mux)
	b.registerManager(api)
	b.registerBrowser(api)
	return api
}

func newAPI(mux *http.ServeMux) huma.API {
	api := openapi.New(mux, "credential-api", APIVersion)
	document := api.OpenAPI()
	document.Info.Description = description
	document.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
		"managerToken":   {Type: "http", Scheme: "bearer", Description: "ServiceAccount token from a TokenRequest for the service's audience, lasting at most one hour. Kubernetes RBAC must allow the account create on credential.giantswarm.io operations in the operation's namespace."},
		"browserSession": {Type: "apiKey", In: "cookie", Name: "__Host-" + sessionCookie, Description: "The service's own sign-in session: a Secure, HttpOnly, host-only cookie with Path=/ on the credential service's host."},
	}
	return api
}

func refuse(ctx huma.Context, err error) {
	status, title, detail := details(err)
	ctx.SetHeader("Content-Type", "application/problem+json")
	ctx.SetStatus(status)
	_ = json.NewEncoder(ctx.BodyWriter()).Encode(&huma.ErrorModel{Title: title, Status: status, Detail: detail})
}

// registerManager registers the operations managers call with their ServiceAccount token.
func (b *Browser) registerManager(api huma.API) {
	document := api.OpenAPI()
	manager := func(ctx huma.Context, next func(huma.Context)) {
		request, _ := humago.Unwrap(ctx)
		scheme, credentials, _ := strings.Cut(ctx.Header("Authorization"), " ")
		var token string
		if len(request.Header.Values("Authorization")) == 1 && strings.EqualFold(scheme, "Bearer") {
			token = strings.TrimLeft(credentials, " ")
			if strings.ContainsAny(token, " \t\r\n,") {
				token = ""
			}
		}
		manager, err := b.service.AuthenticateManager(ctx.Context(), token)
		if err != nil {
			if errors.Is(err, errManagerUnauthenticated) {
				ctx.SetHeader("WWW-Authenticate", bearerChallenge(token))
			}
			refuse(ctx, err)
			return
		}
		next(huma.WithValue(ctx, managerKey, manager))
	}

	huma.Register(api, huma.Operation{
		OperationID: "openOperation", Method: http.MethodPost, Path: managerAPI, Tags: managerTags,
		Summary:     "Open an operation, or return the existing one for the same request.",
		Description: "A new operation answers 201 with its URL in Location. Opening the same requestId again with identical metadata answers 200 with the existing operation: a pending one until it expires, and a complete, cancelled or uncertain one for an hour after expiry. Different metadata under the same requestId is refused with 409. A full operation capacity answers 429.",
		Security:    managerSecurity, Middlewares: huma.Middlewares{manager}, DefaultStatus: http.StatusCreated, MaxBodyBytes: 128 * 1024,
		Responses: map[string]*huma.Response{
			"200": {
				Description: "The existing operation for the same request.",
				Headers:     map[string]*huma.Param{"Location": {Description: "The operation's URL on this API.", Schema: &huma.Schema{Type: huma.TypeString}}},
				Content:     map[string]*huma.MediaType{"application/json": {Schema: document.Components.Schemas.Schema(reflect.TypeFor[Status](), true, "")}},
			},
		},
		Errors: []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusConflict, http.StatusTooManyRequests, http.StatusServiceUnavailable},
	}, func(ctx context.Context, input *openInput) (*openOutput, error) {
		status, err := b.service.Open(ctx, ctx.Value(managerKey).(Manager), input.Body)
		if err != nil {
			return nil, apiError(err)
		}
		output := &openOutput{Status: http.StatusOK, Location: managerAPI + "/" + status.ID, Body: status}
		if status.created {
			output.Status = http.StatusCreated
		}
		return output, nil
	})
	huma.Register(api, huma.Operation{
		OperationID: "getOperation", Method: http.MethodGet, Path: managerAPI + "/{id}", Tags: managerTags,
		Summary:     "The operation's status, for the manager that opened it.",
		Description: "A complete commit operation's status carries the encrypted file in file, on every read until the record expires, an hour after expiresAt. Another manager's operation, an apply operation and an operation that is not complete get no file.",
		Security:    managerSecurity, Middlewares: huma.Middlewares{manager},
		Errors: []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusServiceUnavailable},
	}, func(ctx context.Context, input *operationPath) (*statusOutput, error) {
		status, err := b.service.ManagerStatus(ctx, ctx.Value(managerKey).(Manager), input.ID)
		if err != nil {
			return nil, apiError(err)
		}
		return &statusOutput{Body: status}, nil
	})
	huma.Register(api, huma.Operation{
		OperationID: "cancelOperation", Method: http.MethodPost, Path: managerAPI + "/{id}/cancel", Tags: managerTags,
		Summary:     "End a pending operation, for example after the person declined.",
		Description: "A pending operation becomes cancelled and its link can no longer save. A complete or cancelled operation is returned unchanged; an uncertain one is refused with 409.",
		Security:    managerSecurity, Middlewares: huma.Middlewares{manager},
		Errors: []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusServiceUnavailable},
	}, func(ctx context.Context, input *operationPath) (*statusOutput, error) {
		status, err := b.service.Withdraw(ctx, ctx.Value(managerKey).(Manager), input.ID)
		if err != nil {
			return nil, apiError(err)
		}
		return &statusOutput{Body: status}, nil
	})
}

// registerBrowser registers the operations of the page and the person's browser session.
func (b *Browser) registerBrowser(api huma.API) {
	browser := func(write bool) func(huma.Context, func(huma.Context)) {
		return func(ctx huma.Context, next func(huma.Context)) {
			request, _ := humago.Unwrap(ctx)
			origin, _ := b.origin(request)
			if !write && !validRead(request) {
				refuse(ctx, errCrossSiteRequest)
				return
			}
			session, err := b.session(request, origin)
			if err == nil && write && !validWrite(request, session, origin) {
				err = errCrossSiteRequest
			}
			if err != nil {
				refuse(ctx, err)
				return
			}
			next(huma.WithValue(ctx, browserKey, &browserCall{origin: origin, request: request, session: session, huma: ctx}))
		}
	}
	huma.Register(api, huma.Operation{
		OperationID: "signIn", Method: http.MethodGet, Path: browserPrefix + "/signin", Tags: browserTags,
		Summary: "Start sign-in for an operation (authorization code with S256 PKCE).",
		Parameters: []*huma.Param{
			{Name: "operation", In: "query", Required: true, Description: "The operation to sign in for.", Schema: &huma.Schema{Type: huma.TypeString, Pattern: "^[0-9a-f]{48}$"}},
		},
		Responses: map[string]*huma.Response{"302": redirect("Redirect to the identity provider."), "400": {Description: "Invalid operation or return path."}, "404": {Description: "Unknown operation."}, "429": {Description: "Too many sign-ins."}},
	}, func(context.Context, *struct{}) (*huma.StreamResponse, error) {
		return raw(func(writer http.ResponseWriter, request *http.Request) {
			origin, _ := b.origin(request)
			b.signIn(writer, request, origin)
		}), nil
	})
	huma.Register(api, huma.Operation{
		OperationID: "signInCallback", Method: http.MethodGet, Path: browserPrefix + "/callback", Tags: browserTags,
		Summary:   "OIDC redirect URI. Creates a browser session after validating the sign-in and the operation's owner.",
		Responses: map[string]*huma.Response{"303": redirect("Redirect to the page."), "403": {Description: "Sign-in refused."}, "404": {Description: "Unknown operation."}},
	}, func(context.Context, *struct{}) (*huma.StreamResponse, error) {
		return raw(func(writer http.ResponseWriter, request *http.Request) {
			origin, _ := b.origin(request)
			b.callback(writer, request, origin)
		}), nil
	})
	huma.Register(api, huma.Operation{
		OperationID: "pageScript", Method: http.MethodGet, Path: browserPrefix + "/app.js", Tags: browserTags,
		Summary:   "The page's script.",
		Responses: map[string]*huma.Response{"200": {Description: "Script.", Content: map[string]*huma.MediaType{javascriptContent: {}}}},
	}, func(context.Context, *struct{}) (*scriptOutput, error) {
		return &scriptOutput{ContentType: javascriptContent, Body: []byte(script)}, nil
	})
	huma.Register(api, huma.Operation{
		OperationID: "pageStyle", Method: http.MethodGet, Path: browserPrefix + "/app.css", Tags: browserTags,
		Summary:   "The page's stylesheet.",
		Responses: map[string]*huma.Response{"200": {Description: "Stylesheet.", Content: map[string]*huma.MediaType{"text/css": {}}}},
	}, func(context.Context, *struct{}) (*scriptOutput, error) {
		return &scriptOutput{ContentType: "text/css; charset=utf-8", Body: []byte(style)}, nil
	})
	huma.Register(api, huma.Operation{
		OperationID: "signOut", Method: http.MethodPost, Path: browserPrefix + "/signout", Tags: browserTags,
		Summary:     "End the session, so the person can sign in with another login.",
		Description: "Only the page's own request is accepted: the exact origin, X-Credential-Request: 1 and not cross-site.",
		Parameters:  append([]*huma.Param{{Name: "Origin", In: inHeader, Required: true, Description: "The exact origin of the host serving the page.", Schema: &huma.Schema{Type: huma.TypeString}}}, readParameters...),
		Responses:   map[string]*huma.Response{"204": {Description: "Session ended."}, "403": {Description: "Not the page's own request."}},
	}, func(context.Context, *struct{}) (*huma.StreamResponse, error) {
		return raw(func(writer http.ResponseWriter, request *http.Request) {
			origin, _ := b.origin(request)
			if request.Header.Get("Origin") != origin || !validRead(request) {
				respondError(writer, errCrossSiteRequest)
				return
			}
			http.SetCookie(writer, b.endSession(request.Context(), request, origin))
			writer.WriteHeader(http.StatusNoContent)
		}), nil
	})
	huma.Register(api, huma.Operation{
		OperationID: "page", Method: http.MethodGet, Path: browserPrefix + "/{id}", Tags: browserTags,
		Summary:    "The page that shows the confirmation and takes the values.",
		Parameters: []*huma.Param{{Name: "id", In: "path", Required: true, Schema: &huma.Schema{Type: huma.TypeString}}},
		Responses: map[string]*huma.Response{
			"200": {Description: "Page.", Content: htmlContent},
			"303": redirect("No session; redirect to sign-in."),
			"400": {Description: "Not an operation link.", Content: htmlContent},
			"403": {Description: "The session is another sign-in than the operation's; the page offers a sign-in with another login.", Content: htmlContent},
			"404": {Description: "Unknown or expired operation.", Content: htmlContent},
		},
	}, func(context.Context, *struct{}) (*huma.StreamResponse, error) {
		return raw(func(writer http.ResponseWriter, request *http.Request) {
			origin, _ := b.origin(request)
			id := request.PathValue("id")
			if !validOperationID(id) {
				writeNotice(writer, errMalformedRequest, noticeFor(errMalformedRequest))
				return
			}
			session, err := b.session(request, origin)
			if err != nil {
				http.Redirect(writer, request, operationSignInPath(id), http.StatusSeeOther)
				return
			}
			body, status := page, http.StatusOK
			_, err = b.service.owned(request.Context(), session.Person, id)
			switch {
			case errors.Is(err, errSignInMismatch):
				b.service.refuse(request.Context(), nil, id, session.Person, stepPage, err)
				body, status = strings.Replace(page, "<body>", "<body "+otherLoginMarker+">", 1), http.StatusForbidden
			case errors.Is(err, errOperationGone):
				writeNotice(writer, err, noticeFor(err))
				return
			}
			writer.Header().Set("Content-Type", "text/html; charset=utf-8")
			writer.WriteHeader(status)
			_, _ = writer.Write([]byte(body))
		}), nil
	})
	huma.Register(api, huma.Operation{
		OperationID: "getConfirmation", Method: http.MethodGet, Path: browserAPI + "/{id}", Tags: browserTags,
		Summary:  "The confirmation the person reads before entering values.",
		Security: browserSecurity, Parameters: readParameters, Middlewares: huma.Middlewares{browser(false)},
		Errors: []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusServiceUnavailable},
	}, func(ctx context.Context, input *operationPath) (*confirmationOutput, error) {
		call := ctx.Value(browserKey).(*browserCall)
		confirmation, err := b.service.Confirmation(ctx, call.session.Person, call.session.user(), input.ID)
		if err != nil {
			return nil, b.browserError(call, err)
		}
		output := &confirmationOutput{}
		output.Body.Operation, output.Body.CSRF = confirmation, call.session.CSRF
		return output, nil
	})
	huma.Register(api, huma.Operation{
		OperationID: "saveOperation", Method: http.MethodPost, Path: browserAPI + "/{id}/save", Tags: browserTags,
		Summary:  "Save the values in apply or commit mode as the person. Ends the session on success.",
		Security: browserSecurity, Parameters: csrfParameters, Middlewares: huma.Middlewares{browser(true)}, MaxBodyBytes: 2 << 20,
		Errors: []int{http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusTooManyRequests, http.StatusServiceUnavailable},
	}, func(ctx context.Context, input *saveInput) (*statusOutput, error) {
		call := ctx.Value(browserKey).(*browserCall)
		status, err := b.service.Save(ctx, call.session.Person, call.session.user(), input.ID, input.Body)
		if err != nil {
			return nil, b.browserError(call, err)
		}
		if hasCondition(status.Conditions, conditionComplete, conditionTrue) {
			call.huma.AppendHeader("Set-Cookie", b.endSession(ctx, call.request, call.origin).String())
		}
		return &statusOutput{Body: status}, nil
	})
	huma.Register(api, huma.Operation{
		OperationID: "cancelOperationAsPerson", Method: http.MethodPost, Path: browserAPI + "/{id}/cancel", Tags: browserTags,
		Summary:  "Cancel a pending operation as the person. Ends the session.",
		Security: browserSecurity, Parameters: csrfParameters, Middlewares: huma.Middlewares{browser(true)}, MaxBodyBytes: 4096,
		Errors: []int{http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusConflict},
	}, func(ctx context.Context, input *cancelInput) (*cancelOutput, error) {
		call := ctx.Value(browserKey).(*browserCall)
		conditions, err := b.service.Cancel(ctx, call.session.Person, input.ID, input.Body.Version)
		if err != nil {
			return nil, b.browserError(call, err)
		}
		call.huma.AppendHeader("Set-Cookie", b.endSession(ctx, call.request, call.origin).String())
		output := &cancelOutput{}
		output.Body.Conditions = conditions
		return output, nil
	})
}

// BrowserHandler serves the page, its API and the probes. Paths under /credentials answer only
// on the configured credential origin's host; the manager API is not served here.
func (b *Browser) BrowserHandler() http.Handler {
	mux := http.NewServeMux()
	b.health.Mount(mux)
	b.registerBrowser(newAPI(mux))
	return withSecurityHeaders(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if browserPath(request.URL.Path) {
			if _, ok := b.origin(request); !ok {
				respondError(writer, errMalformedRequest)
				return
			}
		}
		mux.ServeHTTP(writer, request)
	}))
}

// ManagerHandler serves the manager API alone, on the listener the NetworkPolicy opens only to
// the managers' namespaces.
func (b *Browser) ManagerHandler() http.Handler {
	mux := http.NewServeMux()
	b.registerManager(newAPI(mux))
	return withSecurityHeaders(mux)
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store, max-age=0")
		writer.Header().Set("Pragma", "no-cache")
		writer.Header().Set("X-Frame-Options", "DENY")
		writer.Header().Set("Referrer-Policy", "no-referrer")
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		writer.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		writer.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		next.ServeHTTP(writer, request)
	})
}

func browserPath(path string) bool {
	return path == browserPrefix || strings.HasPrefix(path, browserPrefix+"/")
}

const description = `Write-only credential entry into Kubernetes Secrets.

A manager opens an operation for a person; the person signs in on the page credential-api serves, confirms the Secret and enters the values. In apply mode credential-api writes them to a Kubernetes Secret as that person; in commit mode it encrypts the Secret for the installation's SOPS key and hands the encrypted file to the manager, in the operation's status, for a pull request. Managers and whatever they serve only ever see the operation's status and that encrypted file. No endpoint returns a credential value.

Managers call /v1/operations on the in-cluster Service's manager port with a ServiceAccount token issued for the service's audience; Kubernetes RBAC decides in which namespaces they may open operations. People use /credentials on credential-api's own host, with the service's own sign-in session, opened in a popup, through URL elicitation or from a command line. Another login or bearer token is not accepted.

Errors are RFC 9457 problem details.`
