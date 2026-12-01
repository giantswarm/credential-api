package credential

import (
	"net/url"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

// validateCreate checks a manager's request against the contract and the manager's prefixes,
// before any API call.
func validateCreate(request Create, prefixes []string) error {
	if request.Mode != "apply" {
		return errUnsupportedMode
	}
	if request.RequestID == "" || len(request.RequestID) > 256 || !validIssuer(request.Person.Issuer) || request.Person.Subject == "" || len(request.Person.Subject) > 512 || len(request.Description) > 2048 || len(request.Consumers) == 0 || len(request.Consumers) > 64 || len(validation.IsDNS1123Subdomain(request.Secret)) > 0 || len(validation.IsDNS1123Label(request.Namespace)) > 0 {
		return errMalformedRequest
	}
	if request.Actor != nil && (!validIssuer(request.Actor.Issuer) || request.Actor.Subject == "" || len(request.Actor.Subject) > 512) {
		return errMalformedRequest
	}
	if !ownsSecret(prefixes, request.Secret) {
		return refused(errManagerRefused, "Secret name outside the manager's prefixes")
	}
	if err := validateFields(request.Fields); err != nil {
		return err
	}
	for _, consumer := range request.Consumers {
		if consumer.Kind == "" || len(consumer.Kind) > 128 || consumer.Name == "" || len(consumer.Name) > 253 || len(consumer.Destinations) == 0 || len(consumer.Destinations) > 64 {
			return errMalformedRequest
		}
		for _, destination := range consumer.Destinations {
			parsed, err := url.Parse(destination)
			if err != nil || parsed.Scheme != httpsScheme || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
				return errMalformedRequest
			}
		}
	}
	return validateConsumerIdentities(request.Consumers)
}

// ownsSecret reports whether name starts with one of the prefixes and has more after it.
func ownsSecret(prefixes []string, name string) bool {
	return slices.ContainsFunc(prefixes, func(prefix string) bool {
		return strings.HasPrefix(name, prefix) && len(name) > len(prefix)
	})
}
