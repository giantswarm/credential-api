// Package destinations is the Go form of the credential destination contract that agent-platform's
// admission policy enforces: which Secrets an object of a consumer kind sends, where it sends each,
// and the credential-destinations list of an organization namespace that allows it.
//
// A destination is stored in one form: the origin of an HTTPS address, with a lowercase host and no
// default port, provider:<Name> for a model a provider serves, or endpoint:<organization> for a
// model an organization serves.
//
// testdata/references.json holds the derivation's cases as data, so the admission policy's tests
// can check the same cases.
package destinations
