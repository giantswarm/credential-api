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

// Consumer is an object that uses the Secret, shown to the person as text. Kind and Name are
// printable ASCII without whitespace.
type Consumer struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// Field is one value to ask for, as a JSON Schema 2020-12 property: string, number, integer or
// boolean, always write-only.
//
// A string Field with ContentMediaType (JSON Schema validation, section 8.4) is a document the
// person uploads as a file, at most 64 KiB: MediaTypeJSON opts it into a JSON syntax check,
// separate from validation of the enclosing request; MediaTypeText takes any UTF-8 text.
// ContentSchema, on a MediaTypeJSON Field only, is the JSON Schema 2020-12 the uploaded document
// must match (validation, section 8.5): at most 16 KiB, using only type, properties, required,
// additionalProperties, const, enum, pattern, minLength, maxLength, title and description.
// Credential validity beyond that structure is the consumer's responsibility.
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

	ContentMediaType string         `json:"contentMediaType,omitempty"`
	ContentSchema    map[string]any `json:"contentSchema,omitempty"`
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

// Verbs are the Kubernetes verbs the person needs on the Secret. Both need Fields.
const (
	// VerbCreate writes a new Secret.
	VerbCreate = "create"
	// VerbUpdate writes new values over an existing Secret.
	VerbUpdate = "update"
)

// Request opens an operation. Opening the same RequestID again with the same request returns
// the same operation.
//
// Kubernetes RBAC must allow the manager create on credential.giantswarm.io operations in
// Namespace. As for any Kubernetes create, the review names no resource, so RBAC resourceNames
// cannot scope it.
//
// Name and GenerateName follow Kubernetes metadata. VerbUpdate names the existing Secret in Name.
// VerbCreate sets GenerateName, the new Secret's name prefix including its trailing separator:
// like the API server, credential-api cuts it to 58 characters and appends five random
// characters, and returns the name in Status.Name once the operation is complete. Both start
// with the installation's Secret name prefix (by default tenant-credential-); Open answers any
// other name with a 400 Error.
type Request struct {
	RequestID    string     `json:"requestId"`
	Person       Person     `json:"person"`
	Actor        *Actor     `json:"actor,omitempty"`
	Namespace    string     `json:"namespace"`
	Name         string     `json:"name,omitempty"`
	GenerateName string     `json:"generateName,omitempty"`
	Mode         string     `json:"mode"`
	Verb         string     `json:"verb"`
	Fields       Fields     `json:"fields"`
	Consumers    []Consumer `json:"consumers"`
	Recipients   []string   `json:"recipients,omitempty"`
	Description  string     `json:"description,omitempty"`
}

// Condition is one observation of an operation, in the JSON shape of a Kubernetes
// metav1.Condition.
type Condition struct {
	Type               string    `json:"type"`
	Status             string    `json:"status"`
	Reason             string    `json:"reason"`
	Message            string    `json:"message"`
	LastTransitionTime time.Time `json:"lastTransitionTime"`
}

// Condition types: Approved and Denied as on a Kubernetes CertificateSigningRequest, Complete as
// on a Job. A pending operation has none.
const (
	// ConditionApproved is True once the person confirmed and the save began.
	ConditionApproved = "Approved"
	// ConditionDenied is True once the operation was cancelled, by the person
	// (ReasonCancelledByPerson) or the manager (ReasonCancelledByManager). Nothing was saved.
	ConditionDenied = "Denied"
	// ConditionComplete is True once the values are saved (apply) or encrypted (commit); Unknown
	// with ReasonOutcomeUncertain when an apply save may or may not have happened, which is never
	// retried unconditionally.
	ConditionComplete = "Complete"
)

// Condition statuses.
const (
	ConditionTrue    = "True"
	ConditionFalse   = "False"
	ConditionUnknown = "Unknown"
)

// Condition reasons.
const (
	ReasonConfirmedByPerson  = "ConfirmedByPerson"
	ReasonCancelledByPerson  = "CancelledByPerson"
	ReasonCancelledByManager = "CancelledByManager"
	ReasonSaved              = "Saved"
	ReasonEncrypted          = "Encrypted"
	ReasonOutcomeUncertain   = "OutcomeUncertain"
)

// Status is what a manager sees of an operation; it never holds a value. Name, the Secret's name,
// is set once the operation is complete. File is set only on Status, for the manager that opened a
// complete commit operation: the SOPS-encrypted v1 Secret to commit, until the operation's record
// expires an hour after ExpiresAt.
type Status struct {
	ID         string      `json:"id"`
	Mode       string      `json:"mode"`
	ExpiresAt  time.Time   `json:"expiresAt"`
	URL        string      `json:"url"`
	Name       string      `json:"name,omitempty"`
	Conditions []Condition `json:"conditions"`
	File       string      `json:"file,omitempty"`
}

// Condition returns the condition of conditionType, or nil when the status has none.
func (s Status) Condition(conditionType string) *Condition {
	for index := range s.Conditions {
		if s.Conditions[index].Type == conditionType {
			return &s.Conditions[index]
		}
	}
	return nil
}
