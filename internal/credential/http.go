package credential

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/giantswarm/credential-api/api"
)

func respond(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func respondError(writer http.ResponseWriter, err error) {
	status := http.StatusServiceUnavailable
	switch err {
	case errInvalid, errMode:
		status = http.StatusBadRequest
	case errOwner, errForbidden:
		status = http.StatusForbidden
	case errNotFound:
		status = http.StatusNotFound
	case errConflict, errUncertain:
		status = http.StatusConflict
	case errLimited:
		status = http.StatusTooManyRequests
	default:
		err = errUnavailable
	}
	requestErrors.WithLabelValues(strconv.Itoa(status)).Inc()
	message := err.Error()
	if err == errForbidden {
		message = "Ask an admin: an admin must start setup with their own sign-in"
	}
	respond(writer, status, map[string]string{"error": message})
}

func decode(writer http.ResponseWriter, request *http.Request, target any, limit int64) bool {
	if !jsonContent(request) {
		respondError(writer, errInvalid)
		return false
	}
	request.Body = http.MaxBytesReader(writer, request.Body, limit)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		respondError(writer, errInvalid)
		return false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		respondError(writer, errInvalid)
		return false
	}
	return true
}

// route is one served endpoint. The table is the single list of routes, which docs/openapi.yaml
// must match.
type route struct {
	pattern string
	handle  http.HandlerFunc
}

func (b *Browser) routes() []route {
	manager := func(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
		return func(writer http.ResponseWriter, request *http.Request) {
			identity, err := b.service.AuthenticateManager(request.Context(), strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer "))
			if err != nil {
				respondError(writer, err)
				return
			}
			next(writer, request, identity)
		}
	}
	browserWrite := func(next func(http.ResponseWriter, *http.Request, string, *browserSession)) http.HandlerFunc {
		return func(writer http.ResponseWriter, request *http.Request) {
			origin, _ := b.origin(request)
			session, err := b.session(request, origin)
			if err != nil || !validWrite(request, session, origin) {
				respondError(writer, errOwner)
				return
			}
			next(writer, request, origin, session)
		}
	}
	return []route{
		{"GET /healthz", func(writer http.ResponseWriter, request *http.Request) { writer.WriteHeader(http.StatusNoContent) }},
		{"GET /readyz", func(writer http.ResponseWriter, request *http.Request) {
			if !b.ready(request.Context()) {
				writer.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			writer.WriteHeader(http.StatusNoContent)
		}},
		{"GET /v1/openapi.yaml", func(writer http.ResponseWriter, request *http.Request) {
			writer.Header().Set("Content-Type", "application/yaml")
			_, _ = writer.Write(api.OpenAPI)
		}},
		{"POST " + managerAPI, manager(func(writer http.ResponseWriter, request *http.Request, identity string) {
			var creation Create
			if !decode(writer, request, &creation, 128*1024) {
				return
			}
			status, err := b.service.Open(request.Context(), identity, creation)
			if err != nil {
				respondError(writer, err)
				return
			}
			respond(writer, http.StatusCreated, status)
		})},
		{"GET " + managerAPI + "/{id}", manager(func(writer http.ResponseWriter, request *http.Request, identity string) {
			status, err := b.service.ManagerStatus(request.Context(), identity, request.PathValue("id"))
			if err != nil {
				respondError(writer, err)
				return
			}
			respond(writer, http.StatusOK, status)
		})},
		{"POST " + managerAPI + "/{id}/cancel", manager(func(writer http.ResponseWriter, request *http.Request, identity string) {
			status, err := b.service.Withdraw(request.Context(), identity, request.PathValue("id"))
			if err != nil {
				respondError(writer, err)
				return
			}
			respond(writer, http.StatusOK, status)
		})},
		{"GET " + browserPrefix + "/signin", func(writer http.ResponseWriter, request *http.Request) {
			origin, _ := b.origin(request)
			b.signIn(writer, request, origin)
		}},
		{"GET " + browserPrefix + "/callback", func(writer http.ResponseWriter, request *http.Request) {
			origin, _ := b.origin(request)
			b.callback(writer, request, origin)
		}},
		{"GET " + browserPrefix + "/app.js", func(writer http.ResponseWriter, request *http.Request) {
			writer.Header().Set("Content-Type", "text/javascript")
			_, _ = io.WriteString(writer, script)
		}},
		{"GET " + browserPrefix + "/{id}", func(writer http.ResponseWriter, request *http.Request) {
			origin, _ := b.origin(request)
			id := request.PathValue("id")
			if _, err := b.session(request, origin); err != nil {
				http.Redirect(writer, request, browserPrefix+"/signin?"+url.Values{operationKey: {id}}.Encode(), http.StatusSeeOther)
				return
			}
			writer.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(writer, page)
		}},
		{"GET " + browserAPI + "/{id}", func(writer http.ResponseWriter, request *http.Request) {
			origin, _ := b.origin(request)
			if !validRead(request) {
				respondError(writer, errOwner)
				return
			}
			session, err := b.session(request, origin)
			if err != nil {
				respondError(writer, err)
				return
			}
			confirmation, err := b.service.Confirm(request.Context(), session.Person, session.Token, request.PathValue("id"))
			if err != nil {
				respondError(writer, err)
				return
			}
			respond(writer, http.StatusOK, map[string]any{"operation": confirmation, "csrf": session.CSRF})
		}},
		{"POST " + browserAPI + "/{id}/save", browserWrite(func(writer http.ResponseWriter, request *http.Request, origin string, session *browserSession) {
			var save Save
			if !decode(writer, request, &save, 2<<20) {
				return
			}
			status, err := b.service.Save(request.Context(), session.Person, session.Token, request.PathValue("id"), save)
			if err != nil {
				respondError(writer, err)
				return
			}
			if status.State == complete {
				b.endSession(writer, request, origin)
			}
			respond(writer, http.StatusOK, status)
		})},
		{"POST " + browserAPI + "/{id}/cancel", browserWrite(func(writer http.ResponseWriter, request *http.Request, origin string, session *browserSession) {
			var cancellation struct {
				Version string `json:"version"`
			}
			if !decode(writer, request, &cancellation, 4096) {
				return
			}
			if err := b.service.Cancel(request.Context(), session.Person, request.PathValue("id"), cancellation.Version); err != nil {
				respondError(writer, err)
				return
			}
			b.endSession(writer, request, origin)
			respond(writer, http.StatusOK, map[string]string{"state": cancelled})
		})},
	}
}

func (b *Browser) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, route := range b.routes() {
		mux.HandleFunc(route.pattern, route.handle)
	}
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store, max-age=0")
		writer.Header().Set("Pragma", "no-cache")
		writer.Header().Set("X-Frame-Options", "DENY")
		writer.Header().Set("Referrer-Policy", "no-referrer")
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		writer.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if !internalPath(request.URL.Path) {
			if _, ok := b.origin(request); !ok {
				respondError(writer, errInvalid)
				return
			}
		}
		mux.ServeHTTP(writer, request)
	})
}

// internalPath reports the paths served to the cluster rather than to browsers: probes and the
// manager API, which managers reach through the Service and authenticate with their token.
func internalPath(path string) bool {
	return path == "/healthz" || path == "/readyz" || path == "/v1/openapi.yaml" || path == managerAPI || strings.HasPrefix(path, managerAPI+"/")
}
