package credential

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
)

const (
	fieldTypeString  = "string"
	fieldTypeBoolean = "boolean"
	fieldTypeNumber  = "number"
	fieldTypeInteger = "integer"
	operationKey     = "operation"
	fileKey          = "file"
	jsonNull         = "null"
	httpsScheme      = "https"
	labelEnabled     = "true"
	lifetime         = 15 * time.Minute
	retention        = time.Hour
	quotaConfigMaps  = 4096
	// retainedPerCapacity is how many lifetimes fit in lifetime plus retention, rounded up.
	retainedPerCapacity    = int64((lifetime + retention + lifetime - 1) / lifetime)
	saveBudget             = 30 * time.Second
	writeBudget            = 10 * time.Second
	auditLabel             = "credential.giantswarm.io/audit"
	auditOperationLabel    = "credential.giantswarm.io/audit-operation"
	operationLabel         = "credential.giantswarm.io/operation"
	operationAnnotation    = "credential.giantswarm.io/operation"
	namespaceUIDAnnotation = "credential.giantswarm.io/namespace-uid"
	pending                = "pending"
	saving                 = "saving"
	uncertain              = "uncertain"
	complete               = "complete"
	cancelled              = "cancelled"
	// fileGrace is how long after the operation's deadline its manager can still fetch the file.
	fileGrace           = 5 * time.Minute
	attemptAnnotation   = "credential.giantswarm.io/attempt"
	expiresAtAnnotation = "credential.giantswarm.io/expires-at"
	fileWaiting         = "waiting"
	fileExpired         = "expired"
	fileAcknowledged    = "acknowledged"
)

var (
	errMalformedRequest         = errors.New("invalid credential request")
	errDependencyUnavailable    = errors.New("credential service unavailable")
	errFilePreconditionRequired = errors.New("acknowledgement requires the fetched file's ETag in If-Match")
	errFilePreconditionInvalid  = errors.New("If-Match must contain explicit entity-tags; wildcard acknowledgements are unsupported")
	errFilePreconditionFailed   = errors.New("file does not match the acknowledgement's If-Match")
	errOperationGone            = errors.New("operation unavailable; restart from the original request")
	// errNamespaceNotServed answers a request in a namespace the namespace selector does not
	// select, or that does not exist.
	errNamespaceNotServed = errors.New("credential-api does not serve this namespace")
	// errDestinationListMissing answers an open or a save in a namespace without its destination
	// list, which credential-api never creates.
	errDestinationListMissing = errors.New("the namespace has no destination list; the platform must create it before credentials can be requested or saved there")
	// errDestinationListFull answers a save whose entry or list would exceed its size limit.
	errDestinationListFull = errors.New("the namespace's destination list has no room for this entry; ask an admin of the platform")
	// errNoSession answers a browser request without a valid session: none, an expired or
	// unreadable one, or a sign-in flow that did not complete.
	errNoSession = errors.New("not signed in; open the link you were sent to sign in")
	// errCrossSiteRequest answers a browser request that fails the page's own-request checks: the
	// exact origin, the CSRF token, the request header and not cross-site.
	errCrossSiteRequest = errors.New("request refused: it did not come from the credential page")
	// errSignInMismatch answers a sign-in whose issuer and subject are not the operation's person's;
	// the same person signed in through another login is another sign-in.
	errSignInMismatch   = errors.New("this operation was opened for another sign-in; reload the page to sign in with that account, sharing a link does not transfer an operation")
	errTokenRejected    = errors.New("the cluster did not accept this sign-in; reload the page to sign in again, and ask an admin if it happens again")
	errOperationChanged = errors.New("operation changed; refresh the confirmation")
	// errManagerUnauthenticated answers a manager call without a bearer token TokenReview accepts
	// as a ServiceAccount's, for the service's audience, lasting at most an hour.
	errManagerUnauthenticated = errors.New("manager token missing or not accepted")
	errManagerRefused         = errors.New("manager refused: its ServiceAccount may not do this here")
	errSecretWriteDenied      = errors.New("person may not write the Secret")
	errOutcomeUncertain       = errors.New("save outcome is uncertain; no unconditional retry is permitted")
	errUnsupportedMode        = errors.New("unsupported mode: apply, or commit where the installation allows it")
	errSecretMissing          = errors.New("the Secret to update no longer exists; start the request again to create it")
	errEntryPending           = errors.New("the value is saved but its destinations are not added yet; save again to finish")
	errSecretExists           = errors.New("the Secret already exists in the cluster and the request does not update it; start the request again as an update")
	errFileTooLarge           = errors.New("the encrypted values exceed the 1 MiB Secret limit; enter smaller values")
	errRateLimited            = errors.New("too many requests; try again shortly")
)

type Person struct {
	Issuer  string `json:"issuer" doc:"HTTPS issuer URL of the person's sign-in."`
	Subject string `json:"subject" doc:"Subject of the person at that issuer, at most 512 characters."`
}

type Actor struct {
	Issuer  string `json:"issuer" doc:"HTTPS issuer URL of the agent acting for the person."`
	Subject string `json:"subject" doc:"Subject of the agent at that issuer, at most 512 characters."`
}

type Consumer struct {
	Kind         string   `json:"kind" minLength:"1" maxLength:"128" pattern:"^[!-~]+$" doc:"Kind of the consumer object referencing the Secret, 1 to 128 printable ASCII characters without whitespace."`
	Name         string   `json:"name" minLength:"1" maxLength:"253" pattern:"^[!-~]+$" doc:"Name of the consumer object, 1 to 253 printable ASCII characters without whitespace."`
	Destinations []string `json:"destinations" minItems:"1" maxItems:"64" doc:"Where the consumer sends the Secret, opaque to credential-api: each 1 to 512 printable ASCII characters without whitespace or comma, stored and shown as given."`
}

type Field struct {
	Type        string   `json:"type" doc:"One of string, number, integer or boolean."`
	Title       string   `json:"title,omitempty" doc:"Label shown on the form, at most 256 characters."`
	Description string   `json:"description,omitempty" doc:"Help text shown on the form, at most 2048 characters."`
	WriteOnly   bool     `json:"writeOnly" doc:"Must be true."`
	MinLength   int      `json:"minLength,omitempty" doc:"String fields only."`
	MaxLength   int      `json:"maxLength,omitempty" doc:"String fields only, at most 65536."`
	Minimum     *float64 `json:"minimum,omitempty" doc:"Number and integer fields only."`
	Maximum     *float64 `json:"maximum,omitempty" doc:"Number and integer fields only."`
	Enum        []string `json:"enum,omitempty" doc:"String fields without contentMediaType only: the allowed values, at most 64."`
	// Content validation is an application check on uploads, separate from JSON Schema validation
	// of the enclosing request, where these keywords are annotations.
	ContentMediaType string `json:"contentMediaType,omitempty" enum:"application/json,text/plain" doc:"String fields only: the value is a document the person uploads as a file, of this media type; application/json requires it to be JSON."`
}

// Fields describes the external page's inputs as a flat JSON Schema 2020-12 object. A string
// property with contentMediaType is uploaded as a file. It is not an MCP form elicitation schema.
type Fields struct {
	Type                 string           `json:"type" doc:"Must be object."`
	Properties           map[string]Field `json:"properties" doc:"One property per Secret key, 1 to 16."`
	Required             []string         `json:"required,omitempty" doc:"Properties the person must fill in."`
	AdditionalProperties bool             `json:"additionalProperties" doc:"Must be false."`
}

type Create struct {
	RequestID   string     `json:"requestId" doc:"The manager's ID for this request, at most 256 characters. Opening it again returns the same operation."`
	Person      Person     `json:"person" doc:"The person who must sign in and enter the values, from the manager's validated caller."`
	Actor       *Actor     `json:"actor,omitempty" doc:"The agent acting for the person, as verified by the manager."`
	Namespace   string     `json:"namespace" doc:"Namespace of the Secret; the installation's namespace selector must select it."`
	Secret      string     `json:"secret" doc:"Name of the Secret. With verb create it is a stem of at most 247 characters, followed by a dash and five random characters credential-api chooses, returned in the status once complete; with verb update it names the existing Secret. The manager's access review carries this name, so RBAC resourceNames on operations can scope a manager to it."`
	Mode        string     `json:"mode" doc:"apply writes the Secret as the person; commit encrypts it for a pull request the manager opens, where the installation allows it."`
	Verb        string     `json:"verb" enum:"create,update" doc:"The Kubernetes verb the person needs on the Secret. create writes a new Secret; update writes new values over an existing one or, with no fields, keeps its value. Both add the consumers' destinations to the Secret's entry in the namespace's destination list; nothing removes one."`
	Fields      Fields     `json:"fields,omitzero" doc:"The values to ask for. Required with verb create; with verb update, empty keeps the existing value and only adds destinations."`
	Consumers   []Consumer `json:"consumers" minItems:"1" maxItems:"64" doc:"Every object that uses the Secret and where each sends it."`
	Recipients  []string   `json:"recipients,omitempty" doc:"Commit mode only: the age public keys the repository's .sops.yaml names for the Secret's file, 1 to 16. Each must be on the installation's list."`
	Description string     `json:"description,omitempty" doc:"Shown as plain text, labelled with the manager, at most 2048 characters."`
}

type Operation struct {
	Create
	ID      string `json:"id"`
	Version string `json:"-"`
	// Name is the Secret the operation writes: a new credential's name with its random suffix,
	// otherwise the request's.
	Name    string `json:"name,omitempty"`
	Manager string `json:"manager"`
	// Access reviews use the complete identity TokenReview established when the operation opened.
	ManagerUID      string                                `json:"managerUid"`
	ManagerGroups   []string                              `json:"managerGroups,omitempty"`
	ManagerExtra    map[string]authorizationv1.ExtraValue `json:"managerExtra,omitempty"`
	NamespaceUID    string                                `json:"namespaceUid"`
	ExpiresAt       time.Time                             `json:"expiresAt"`
	State           string                                `json:"state"`
	Confirmation    string                                `json:"confirmation"`
	ExpectedVersion string                                `json:"expectedVersion,omitempty"`
	// The persisted key appliedVersion carries the write receipt in both modes.
	WriteResourceVersion string    `json:"appliedVersion,omitempty"`
	SavingSince          time.Time `json:"savingSince,omitzero"`
	// FileState tracks a commit operation's encrypted file: waiting from the claim until it is deleted.
	FileState string `json:"file,omitempty"`
	// Destinations is the credential's list entry the save leaves: set before the receipt when only
	// destinations are added or in commit mode, and in finish after an apply value write.
	Destinations []string `json:"destinations,omitempty"`
}

// name is the Secret the operation writes; an operation without a chosen name writes the
// request's.
func (o *Operation) name() string {
	if o.Name != "" {
		return o.Name
	}
	return o.Secret
}

type Status struct {
	ID           string    `json:"id" doc:"Operation ID."`
	State        string    `json:"state" enum:"pending,saving,complete,cancelled,uncertain" doc:"saving while the write is in progress; uncertain when it may or may not have happened, which is never retried unconditionally. A commit operation is never uncertain."`
	Mode         string    `json:"mode" enum:"apply,commit" doc:"The operation's mode."`
	FileState    string    `json:"fileState,omitempty" enum:"waiting,acknowledged,expired" doc:"A complete commit operation's encrypted file: waiting until its manager acknowledges receipt or it expires, five minutes after expiresAt."`
	ExpiresAt    time.Time `json:"expiresAt" doc:"When a pending operation expires."`
	URL          string    `json:"url" doc:"The standalone page to give the person."`
	Secret       string    `json:"secret,omitempty" doc:"A complete operation's Secret: a new credential's name with its random suffix."`
	Destinations []string  `json:"destinations,omitempty" doc:"A complete operation's entry in the namespace's destination list: the confirmed destinations added to the entry it held. In apply mode credential-api wrote it; in commit mode the manager commits it under the Secret's name in the list, added to the entry its repository holds, since another pending pull request may add to the same entry."`
	// created is set when the call opened the operation, not when it returned an existing one.
	created bool
}

// File carries ciphertext and its strong HTTP validator.
type File struct {
	Content []byte
	ETag    string
}

type Confirmation struct {
	Create
	ID           string    `json:"id" doc:"Operation ID."`
	Version      string    `json:"version" doc:"Send back on save or cancel."`
	Manager      string    `json:"manager" doc:"The manager that opened the operation."`
	Installation string    `json:"installation" doc:"The installation the Secret is written in."`
	State        string    `json:"state" enum:"pending,saving,complete,cancelled,uncertain"`
	ExpiresAt    time.Time `json:"expiresAt"`
	Confirmation string    `json:"confirmation" doc:"Digest of what the person confirms; send back on save."`
}

func digest(value any) string {
	body, _ := json.Marshal(value)
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:24])
}

// identifier is stable for a manager's retries of one request, and unpredictable without the key.
func identifier(key []byte, manager Manager, request Create) string {
	body, _ := json.Marshal([]any{manager.Username, manager.UID, request.Person, request.RequestID})
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil)[:24])
}
