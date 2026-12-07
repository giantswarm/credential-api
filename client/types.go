package client

import (
	"encoding/json"
	"time"
)

// Person is the person who signs in and enters the values, from the manager's validated caller.
type Person struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
}

// Actor is the agent acting for the person, as verified by the manager.
type Actor struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
}

// Consumer is an object that uses the Secret and every destination it sends it to. credential-api
// treats destinations as opaque: each is 1 to 512 printable ASCII characters without whitespace
// or comma, stored and shown as given. Kind and Name are printable ASCII without whitespace.
type Consumer struct {
	Kind         string   `json:"kind"`
	Name         string   `json:"name"`
	Destinations []string `json:"destinations"`
}

// Field is one value to ask for: string, file, number, integer or boolean, always write-only.
// The file type is this application's file-picker extension; it is not a JSON Schema primitive.
//
// A file field may opt into application content validation using JSON Schema 2020-12's content
// annotations. ContentMediaType MediaTypeJSON requires JSON; ContentSchema checks that JSON
// against a schema of at most 16 KiB, without loading external documents. This upload check is
// separate from validation of the enclosing request.
type Field struct {
	Type        string   `json:"type"`
	Title       string   `json:"title,omitempty"`
	Description string   `json:"description,omitempty"`
	WriteOnly   bool     `json:"writeOnly"`
	MinLength   int      `json:"minLength,omitempty"`
	MaxLength   int      `json:"maxLength,omitempty"`
	Minimum     *float64 `json:"minimum,omitempty"`
	Maximum     *float64 `json:"maximum,omitempty"`
	Enum        []string `json:"enum,omitempty"`

	ContentMediaType string          `json:"contentMediaType,omitempty"`
	ContentSchema    json.RawMessage `json:"contentSchema,omitempty"`
}

// MediaTypeJSON is the ContentMediaType of a file Field that must be JSON.
const MediaTypeJSON = "application/json"

// Fields are the values to ask for, one property per Secret key.
type Fields struct {
	Type                 string           `json:"type"`
	Properties           map[string]Field `json:"properties"`
	Required             []string         `json:"required,omitempty"`
	AdditionalProperties bool             `json:"additionalProperties"`
}

// Mode is how the values reach the cluster.
const (
	// ModeApply writes the Secret as the person.
	ModeApply = "apply"
	// ModeCommit encrypts the Secret for a pull request the manager opens.
	ModeCommit = "commit"
)

// Actions describe credential-api operations, independently of MCP elicitation response actions.
const (
	// ActionCreate creates a new Secret.
	ActionCreate = "create"
	// ActionReplace writes new values over an existing Secret.
	ActionReplace = "replace"
	// ActionAddDestinations adds destinations to an existing Secret's list entry without changing
	// its values. Fields stays empty. The platform enforces the list's policy.
	ActionAddDestinations = "add-destinations"
)

// Request opens an operation. Opening the same RequestID again with the same request returns
// the same operation.
//
// Namespace must be one the installation's namespace selector selects, and Kubernetes RBAC must
// allow the manager create on credential.giantswarm.io operations there.
//
// Secret is the name of the Secret. With ActionCreate it is a stem of at most 247 characters:
// credential-api adds a dash and five random characters and returns the name in Status.Secret
// once the operation is complete. ActionReplace and ActionAddDestinations name the existing Secret.
type Request struct {
	RequestID   string     `json:"requestId"`
	Person      Person     `json:"person"`
	Actor       *Actor     `json:"actor,omitempty"`
	Namespace   string     `json:"namespace"`
	Secret      string     `json:"secret"`
	Mode        string     `json:"mode"`
	Action      string     `json:"action"`
	Fields      Fields     `json:"fields,omitzero"`
	Consumers   []Consumer `json:"consumers"`
	Recipients  []string   `json:"recipients,omitempty"`
	Description string     `json:"description,omitempty"`
}

// Operation states.
const (
	StatePending   = "pending"
	StateSaving    = "saving"
	StateComplete  = "complete"
	StateCancelled = "cancelled"
	StateUncertain = "uncertain"
)

// States of a complete commit operation's file.
const (
	FileWaiting      = "waiting"
	FileAcknowledged = "acknowledged"
	FileExpired      = "expired"
)

// Status is what a manager sees of an operation; it never holds a value. Secret and Destinations
// are set once the operation is complete: the Secret's name and the credential's entry in the
// namespace's destination list. In commit mode the manager commits that entry, under
// the key Secret, with the encrypted file.
type Status struct {
	ID           string    `json:"id"`
	State        string    `json:"state"`
	Mode         string    `json:"mode"`
	FileState    string    `json:"fileState,omitempty"`
	ExpiresAt    time.Time `json:"expiresAt"`
	URL          string    `json:"url"`
	Secret       string    `json:"secret,omitempty"`
	Destinations []string  `json:"destinations,omitempty"`
}
