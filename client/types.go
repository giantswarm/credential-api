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
type Request struct {
	RequestID    string     `json:"requestId"`
	Person       Person     `json:"person"`
	Actor        *Actor     `json:"actor,omitempty"`
	Organization string     `json:"organization,omitempty"`
	Namespace    string     `json:"namespace"`
	Secret       string     `json:"secret"`
	Mode         string     `json:"mode"`
	Recipients   []string   `json:"recipients,omitempty"`
	Replace      bool       `json:"replace,omitempty"`
	Fields       Fields     `json:"fields"`
	Consumers    []Consumer `json:"consumers"`
	Description  string     `json:"description,omitempty"`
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

// Status is what a manager sees of an operation; it never holds a value.
type Status struct {
	ID        string    `json:"id"`
	State     string    `json:"state"`
	Mode      string    `json:"mode"`
	FileState string    `json:"fileState,omitempty"`
	ExpiresAt time.Time `json:"expiresAt"`
	URL       string    `json:"url"`
}
