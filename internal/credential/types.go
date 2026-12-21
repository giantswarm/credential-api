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
	// fileKey holds a complete commit operation's encrypted file in its record.
	fileKey         = "file"
	jsonNull        = "null"
	httpsScheme     = "https"
	labelEnabled    = "true"
	lifetime        = 15 * time.Minute
	retention       = time.Hour
	quotaConfigMaps = 4096
	// retainedPerCapacity is how many lifetimes fit in lifetime plus retention, rounded up.
	retainedPerCapacity = int64((lifetime + retention + lifetime - 1) / lifetime)
	saveBudget          = 30 * time.Second
	writeBudget         = 10 * time.Second
	operationLabel      = "credential.giantswarm.io/operation"
	operationAnnotation = "credential.giantswarm.io/operation"
	pending             = "pending"
	saving              = "saving"
	uncertain           = "uncertain"
	complete            = "complete"
	cancelled           = "cancelled"
)

var (
	errMalformedRequest = errors.New("invalid credential request")
	// errContentMismatch names no value: the check's own messages may quote the upload.
	errContentMismatch       = errors.New("an uploaded file is not the document its field describes")
	errDependencyUnavailable = errors.New("credential service unavailable")
	errOperationGone         = errors.New("operation unavailable; restart from the original request")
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
	errManagerUnauthenticated  = errors.New("manager token missing or not accepted")
	errManagerRefused          = errors.New("manager refused: its ServiceAccount may not do this here")
	errSecretWriteDenied       = errors.New("person may not write the Secret")
	errOutcomeUncertain        = errors.New("save outcome is uncertain; no unconditional retry is permitted")
	errUnsupportedMode         = errors.New("unsupported mode: apply, or commit where the installation allows it")
	errSecretMissing           = errors.New("the Secret to update no longer exists; start the request again to create it")
	errSecretExists            = errors.New("the Secret already exists in the cluster and the request does not update it; start the request again as an update")
	errSecretNameOutsidePrefix = errors.New("the Secret's name does not start with the installation's Secret name prefix")
	errFileTooLarge            = errors.New("the encrypted values exceed the 1 MiB limit; enter smaller values")
	errRateLimited             = errors.New("too many requests; try again shortly")
)

type Person struct {
	Issuer  string `json:"issuer" doc:"HTTPS issuer URL of the person's sign-in."`
	Subject string `json:"subject" doc:"Subject of the person at that issuer, at most 512 characters."`
}

type Actor struct {
	Issuer  string `json:"issuer" doc:"HTTPS issuer URL of the agent acting for the person."`
	Subject string `json:"subject" doc:"Subject of the agent at that issuer, at most 512 characters."`
}

// Consumer is an object that uses the Secret, shown to the person as text.
type Consumer struct {
	Kind string `json:"kind" minLength:"1" maxLength:"128" pattern:"^[!-~]+$" doc:"Kind of the consumer object referencing the Secret, 1 to 128 printable ASCII characters without whitespace."`
	Name string `json:"name" minLength:"1" maxLength:"253" pattern:"^[!-~]+$" doc:"Name of the consumer object, 1 to 253 printable ASCII characters without whitespace."`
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
	// ContentSchema is asserted on the decoded upload (JSON Schema 2020-12 validation, section 8.5),
	// as an implementation may opt into. It is held to contentSchemaKeywords so that a check takes
	// at most one pass over the upload for each subschema.
	ContentSchema map[string]any `json:"contentSchema,omitempty" doc:"contentMediaType application/json only: the JSON Schema 2020-12 the uploaded document must match, at most 16 KiB, using only type, properties, required, additionalProperties, const, enum, pattern, minLength, maxLength, title and description."`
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
	RequestID    string     `json:"requestId" doc:"The manager's ID for this request, at most 256 characters. Opening it again returns the same operation."`
	Person       Person     `json:"person" doc:"The person who must sign in and enter the values, from the manager's validated caller."`
	Actor        *Actor     `json:"actor,omitempty" doc:"The agent acting for the person, as verified by the manager."`
	Namespace    string     `json:"namespace" doc:"Namespace of the Secret."`
	Name         string     `json:"name,omitempty" doc:"Verb update only: the name of the existing Secret, as Kubernetes metadata.name. It starts with the installation's Secret name prefix."`
	GenerateName string     `json:"generateName,omitempty" doc:"Verb create only: the prefix of the new Secret's name, as Kubernetes metadata.generateName. Like the API server, credential-api cuts it to 58 characters and appends five random characters. It starts with the installation's Secret name prefix. The name is in the status once complete."`
	Mode         string     `json:"mode" doc:"apply writes the Secret as the person; commit encrypts it for a pull request the manager opens, where the installation allows it."`
	Verb         string     `json:"verb" enum:"create,update" doc:"The Kubernetes verb the person needs on the Secret. create writes a new Secret; update writes new values over an existing one."`
	Fields       Fields     `json:"fields" doc:"The values to ask for."`
	Consumers    []Consumer `json:"consumers" minItems:"1" maxItems:"64" doc:"Every object that uses the Secret, shown to the person as text."`
	Recipients   []string   `json:"recipients,omitempty" doc:"Commit mode only: the age public keys the repository's .sops.yaml names for the Secret's file, 1 to 16. Each must be on the installation's list."`
	Description  string     `json:"description,omitempty" doc:"Shown as plain text, labelled with the manager, at most 2048 characters."`
}

type Operation struct {
	Create
	ID      string `json:"id"`
	Version string `json:"-"`
	// SecretName is the Secret the operation writes: for a create the name generated when the
	// operation opened, otherwise the request's name.
	SecretName string `json:"secretName,omitempty"`
	Manager    string `json:"manager"`
	// Access reviews use the complete identity TokenReview established when the operation opened.
	ManagerUID    string                                `json:"managerUid"`
	ManagerGroups []string                              `json:"managerGroups,omitempty"`
	ManagerExtra  map[string]authorizationv1.ExtraValue `json:"managerExtra,omitempty"`
	ExpiresAt     time.Time                             `json:"expiresAt"`
	State         string                                `json:"state"`
	// CancelledBy is who ended a cancelled operation: the person or the manager.
	CancelledBy string `json:"cancelledBy,omitempty"`
	// EndedAt is when the operation became complete or cancelled.
	EndedAt         time.Time `json:"endedAt,omitzero"`
	Confirmation    string    `json:"confirmation"`
	ExpectedVersion string    `json:"expectedVersion,omitempty"`
	// Receipt proves the write happened: the Secret's resource version in apply mode, the claim's
	// start in commit mode.
	Receipt     string    `json:"receipt,omitempty"`
	SavingSince time.Time `json:"savingSince,omitzero"`
	// File is a commit operation's encrypted file, kept in the record beside the operation and
	// written with the receipt.
	File string `json:"-"`
}

// name is the Secret the operation writes: the name generated when it opened, or the request's.
func (o *Operation) name() string {
	if o.SecretName != "" {
		return o.SecretName
	}
	return o.Name
}

// Condition is one observation of an operation, in the shape of a Kubernetes metav1.Condition.
type Condition struct {
	Type               string    `json:"type" enum:"Approved,Denied,Complete" doc:"Approved: the person confirmed and the save began. Denied: the operation was cancelled. Complete: True once the values are saved; Unknown while an apply save's outcome is uncertain, which is never retried unconditionally."`
	Status             string    `json:"status" enum:"True,False,Unknown"`
	Reason             string    `json:"reason" doc:"A CamelCase reason for the condition."`
	Message            string    `json:"message" doc:"A human-readable explanation."`
	LastTransitionTime time.Time `json:"lastTransitionTime" doc:"When the condition last changed."`
}

type Status struct {
	ID         string      `json:"id" doc:"Operation ID."`
	Mode       string      `json:"mode" enum:"apply,commit" doc:"The operation's mode."`
	ExpiresAt  time.Time   `json:"expiresAt" doc:"When a pending operation expires."`
	URL        string      `json:"url" doc:"The standalone page to give the person."`
	Name       string      `json:"name,omitempty" doc:"A complete operation's Secret name; for verb create, the generated one."`
	Conditions []Condition `json:"conditions" doc:"Empty while the operation is pending. Approved and Denied as on a Kubernetes CertificateSigningRequest, Complete as on a Job."`
	File       string      `json:"file,omitempty" doc:"A complete commit operation's SOPS-encrypted v1 Secret, data encrypted for the operation's recipients, ready to commit at the Secret's path. Only the manager that opened the operation reads it, from this operation's status, until the record expires."`
	// created is set when the call opened the operation, not when it returned an existing one.
	created bool
}

type Confirmation struct {
	Create
	ID           string      `json:"id" doc:"Operation ID."`
	Version      string      `json:"version" doc:"Send back on save or cancel."`
	Manager      string      `json:"manager" doc:"The manager that opened the operation."`
	Installation string      `json:"installation" doc:"The installation the Secret is written in."`
	Conditions   []Condition `json:"conditions" doc:"Empty while the operation is pending."`
	ExpiresAt    time.Time   `json:"expiresAt"`
	Confirmation string      `json:"confirmation" doc:"Digest of what the person confirms; send back on save."`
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
