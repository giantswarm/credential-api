package credential

import (
	"crypto/rand"
	"slices"

	apivalidation "k8s.io/apimachinery/pkg/api/validation"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apiserver/pkg/storage/names"
)

const (
	modeApply  = "apply"
	modeCommit = "commit"
	// verbCreate and verbUpdate are the Kubernetes verbs the person needs on the Secret: create
	// writes a new Secret, update writes new values over an existing one.
	verbCreate = "create"
	verbUpdate = "update"
	// suffixLength random characters follow a new Secret's generateName, cut to
	// names.MaxGeneratedNameLength, as the API server generates names.
	suffixLength = 5
	// suffixAlphabet is the API server's (k8s.io/apimachinery/pkg/util/rand): no vowels, so a suffix
	// spells no word, and only characters a DNS label allows.
	suffixAlphabet = "bcdfghjklmnpqrstvwxz2456789"
)

func (c Create) createsSecret() bool { return c.Verb == verbCreate }

// replacesSecret is an update: new values over an existing Secret.
func (c Create) replacesSecret() bool { return c.Verb == verbUpdate }

// requestedName is the Secret the request names: the existing Secret for an update, the
// generateName prefix for a create.
func (c Create) requestedName() string {
	if c.createsSecret() {
		return c.GenerateName
	}
	return c.Name
}

// secretName is the Secret an operation for the request writes: for a create, generateName cut
// to names.MaxGeneratedNameLength followed by a random suffix, chosen when the operation opens so a
// retried save writes the same name and nothing can name the Secret before its save; for an
// update, the existing Secret.
func secretName(request Create) string {
	if !request.createsSecret() {
		return request.Name
	}
	base := request.GenerateName
	if len(base) > names.MaxGeneratedNameLength {
		base = base[:names.MaxGeneratedNameLength]
	}
	return base + randomSuffix()
}

// validSecretNamePrefix accepts a non-empty generateName short enough that the API server's cut
// to names.MaxGeneratedNameLength leaves it whole.
func validSecretNamePrefix(prefix string) bool {
	return prefix != "" && len(prefix) <= names.MaxGeneratedNameLength && len(apivalidation.NameIsDNSSubdomain(prefix, true)) == 0
}

// randomSuffix draws each character uniformly from crypto/rand, unlike the API server's math/rand
// generator, so the name cannot be predicted: bytes at or above the largest multiple of the
// alphabet's length are drawn again.
func randomSuffix() string {
	limit := byte(256 - 256%len(suffixAlphabet))
	suffix := make([]byte, 0, suffixLength)
	draw := make([]byte, 1)
	for len(suffix) < suffixLength {
		_, _ = rand.Read(draw)
		if draw[0] < limit {
			suffix = append(suffix, suffixAlphabet[int(draw[0])%len(suffixAlphabet)])
		}
	}
	return string(suffix)
}

// validateMode accepts apply mode, and commit mode on an installation with commit recipients when
// the manager names only those: a manager cannot have a secret encrypted for a key of its own.
func validateMode(request Create, commitRecipients []string) error {
	switch request.Mode {
	case modeApply:
		if len(request.Recipients) > 0 {
			return errMalformedRequest
		}
		return nil
	case modeCommit:
		if len(commitRecipients) == 0 {
			return errUnsupportedMode
		}
		if len(request.Recipients) == 0 || len(request.Recipients) > 16 {
			return errMalformedRequest
		}
		for _, recipient := range request.Recipients {
			if !slices.Contains(commitRecipients, recipient) {
				return refused(errManagerRefused, "recipient not on the installation's list")
			}
		}
		return nil
	}
	return errUnsupportedMode
}

// validateCreate checks a manager's request against the contract before any API call.
func validateCreate(request Create) error {
	if request.RequestID == "" || len(request.RequestID) > 256 || !validIssuer(request.Person.Issuer) || request.Person.Subject == "" || len(request.Person.Subject) > 512 || len(request.Description) > 2048 || len(request.Consumers) == 0 || len(request.Consumers) > 64 || len(validation.IsDNS1123Label(request.Namespace)) > 0 {
		return errMalformedRequest
	}
	if request.Actor != nil && (!validIssuer(request.Actor.Issuer) || request.Actor.Subject == "" || len(request.Actor.Subject) > 512) {
		return errMalformedRequest
	}
	switch request.Verb {
	case verbCreate:
		if request.Name != "" || request.GenerateName == "" || len(apivalidation.NameIsDNSSubdomain(request.GenerateName, true)) > 0 {
			return errMalformedRequest
		}
	case verbUpdate:
		if request.GenerateName != "" || len(validation.IsDNS1123Subdomain(request.Name)) > 0 {
			return errMalformedRequest
		}
	default:
		return errMalformedRequest
	}
	if err := validateFields(request.Fields); err != nil {
		return err
	}
	for _, consumer := range request.Consumers {
		if !printable(consumer.Kind, 128) || !printable(consumer.Name, 253) {
			return errMalformedRequest
		}
	}
	return nil
}

// printable reports whether value is 1 to limit bytes of printable ASCII without whitespace:
// nothing that renders as something else, so a consumer the person reads is what the manager
// sent.
func printable(value string, limit int) bool {
	if value == "" || len(value) > limit {
		return false
	}
	for index := range len(value) {
		if value[index] < 0x21 || value[index] > 0x7e {
			return false
		}
	}
	return true
}
