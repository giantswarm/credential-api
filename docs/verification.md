# Delivery and verification

The service supports apply and commit operations, Kubernetes access reviews, write-only credential submission and encrypted file collection from the operation's status. [The API contract](api.md) describes the security boundaries; [Upgrading](upgrading.md) describes the required platform and manager-client changes.

## Protocol evidence

The Go suite starts a real Kubernetes 1.37.0 API server and etcd through controller-runtime envtest, with RBAC, OIDC authentication and a credential admission policy. A TLS identity-provider fixture signs OIDC tokens and enforces S256 PKCE. Browser sessions use production encrypted Valkey storage against a protocol-compatible test store. Chromium driven by Playwright 1.63.0 submits text, files and multiple fields through HTTPS, as a page and a popup, and an update of an existing Secret.

The suite verifies:

- ServiceAccount TokenReview authentication for the requested audience and token lifetime with a 401 Bearer challenge, rejection of human identities, and manager authorization scoped to the namespace and the Secret's name (RBAC `resourceNames`) before namespace reads.
- Operation ownership by manager username and UID, retention of the verified UID, groups and extra attributes for browser access reviews, and refusal after a binding is revoked.
- `create` and `update`, both with fields and refused without them; the operation ID annotation on the applied Secret and no other metadata; request fields that carry destinations refused; a missing Secret on update.
- Bounded JSON syntax checks, preservation of file contents, rejection of request-supplied validation schemas, and the distinction between string enums and file uploads.
- Browser ownership, OIDC issuer, audience, authorized party and nonce validation; CSRF, origin and request-header checks; encrypted server-side sessions; sign-out; and session expiry.
- Version-pinned updates that re-pin after a conflict, concurrent saves, disconnected writes, uncertain outcomes, lost receipts and completions and their recovery, the encrypted file in the opening manager's status only, the 1 MiB bound on the whole record before the claim, and cleanup.
- One logged event per save outcome with its person, actor, manager, namespace, Secret, verb and mode, and no value in the log.
- No route left for a listing or a file.
- The rendered chart's unbound manager role, its permissions, routes and restricted container security context.

Synthetic sentinel values are checked against manager responses, operation records, the service log, encrypted session data, browser URLs and storage, console output and network requests. Only direct credential submission carries a value. Credential transports perform no get, list, watch, patch or delete on a person's Secrets. The rendered chart is validated through real API-server requests with an explicitly named context.

Unit and client-contract tests keep `api/openapi.yaml` aligned with generated handlers and verify problem matching, exact numbers, bounded metadata and stable request encoding. The client module has its own race suite.

## Running the checks

Use the dependencies pinned in each module and the tools pinned in `.github/workflows/protocol.yaml`:

```bash
GOWORK=off GOFLAGS=-p=2 \
KUBEBUILDER_ASSETS=/path/to/kubernetes-1.37.0-assets \
CREDENTIAL_API_PLAYWRIGHT=/path/to/playwright-core/index.mjs \
go test -race -count=1 -v ./...
```

Run the client module suite from its directory. Run `go build ./...`, `go vet ./...`, the repository's configured golangci-lint checks, and `pre-commit run --files` for changed files. Setting `OPENAPI_UPDATE=1` when running `TestOpenAPIDocumentIsCurrent` regenerates the API document.

The service image, chart, SBOM, signatures and vulnerability checks must be published and verified before enabling the component. A release does not prove installation readiness: per-namespace manager bindings and compatible clients must be present before the coordinated upgrade. No test deploys an installation.
