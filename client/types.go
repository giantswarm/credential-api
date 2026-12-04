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

// Consumer is an object that uses the Secret and every destination it sends it to: an HTTPS
// address, stored as its origin, provider:<Name> or endpoint:<organization>.
type Consumer struct {
	Kind         string   `json:"kind"`
	Name         string   `json:"name"`
	Destinations []string `json:"destinations"`
}

// Field is one value to ask for: string, file, number, integer or boolean, always write-only.
// The file type is this application's file-picker extension; it is not a JSON Schema primitive.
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
	Format      string   `json:"format,omitempty"`
}

// FormatGoogleServiceAccount is the Format of a file Field that must be a Google service account
// key.
const FormatGoogleServiceAccount = "google-service-account"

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

// Request opens an operation. Opening the same RequestID again with the same request returns
// the same operation.
//
// Secret is the name of the Secret. For a new credential it is a stem of at most 247 characters:
// credential-api adds a dash and five random characters and returns the name in Status.Secret
// once the operation is complete. A replacement and DestinationsOnly name the existing Secret.
//
// DestinationsOnly keeps the existing Secret's value and only allows the consumers' destinations
// for it: Fields stays empty and replacement is implied. The person's save adds the destinations
// to the credential's entry in the namespace's credential-destinations list.
type Request struct {
	RequestID        string     `json:"requestId"`
	Person           Person     `json:"person"`
	Actor            *Actor     `json:"actor,omitempty"`
	Organization     string     `json:"organization,omitempty"`
	Namespace        string     `json:"namespace"`
	Secret           string     `json:"secret"`
	Mode             string     `json:"mode"`
	Recipients       []string   `json:"recipients,omitempty"`
	Replace          bool       `json:"replace,omitempty"`
	DestinationsOnly bool       `json:"destinationsOnly,omitempty"`
	Fields           Fields     `json:"fields,omitzero"`
	Consumers        []Consumer `json:"consumers"`
	Description      string     `json:"description,omitempty"`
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
// namespace's credential-destinations list. In commit mode the manager commits that entry, under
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
