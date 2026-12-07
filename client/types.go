package client

import "time"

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

// Field is one value to ask for, as a JSON Schema 2020-12 property: string, number, integer or
// boolean, always write-only.
//
// A string Field with ContentMediaType (JSON Schema validation, section 8.4) is a document the
// person uploads as a file, at most 64 KiB: MediaTypeJSON opts it into a JSON syntax check,
// separate from validation of the enclosing request; MediaTypeText takes any UTF-8 text.
// Provider-specific structure and credential validity are the consumer's responsibility.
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

	ContentMediaType string `json:"contentMediaType,omitempty"`
}

// Media types of a string Field uploaded as a file.
const (
	// MediaTypeJSON is a document that must be JSON.
	MediaTypeJSON = "application/json"
	// MediaTypeText is any UTF-8 text.
	MediaTypeText = "text/plain"
)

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

// Verbs are the Kubernetes verbs the person needs on the Secret. Both add the consumers'
// destinations to the Secret's entry in the namespace's destination list; nothing removes one.
const (
	// VerbCreate writes a new Secret. Fields is required.
	VerbCreate = "create"
	// VerbUpdate writes new values over an existing Secret or, with empty Fields, keeps its value
	// and only adds destinations.
	VerbUpdate = "update"
)

// Request opens an operation. Opening the same RequestID again with the same request returns
// the same operation.
//
// Namespace must be one the installation's namespace selector selects, and Kubernetes RBAC must
// allow the manager create on credential.giantswarm.io operations there, for the name in Secret:
// RBAC resourceNames can scope a manager to named Secrets.
//
// Secret is the name of the Secret. With VerbCreate it is a stem of at most 247 characters:
// credential-api adds a dash and five random characters and returns the name in Status.Secret
// once the operation is complete. VerbUpdate names the existing Secret.
type Request struct {
	RequestID   string     `json:"requestId"`
	Person      Person     `json:"person"`
	Actor       *Actor     `json:"actor,omitempty"`
	Namespace   string     `json:"namespace"`
	Secret      string     `json:"secret"`
	Mode        string     `json:"mode"`
	Verb        string     `json:"verb"`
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
// namespace's destination list, the confirmed destinations added to the entry the cluster held. In
// commit mode the manager commits that entry under the Secret's name with the encrypted file, added
// to the entry its repository holds, since another pending pull request may add to it too.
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
