package client

// pemPrivateKeyLabel is the RFC 7468 label of the PKCS #8 private key a service account key holds.
const pemPrivateKeyLabel = "PRIVATE KEY"

// GoogleServiceAccountKey is a Field for the JSON key file of a Google service account, as Google
// Cloud downloads it (https://cloud.google.com/iam/docs/keys-create-delete). Its ContentSchema
// requires the members a Google client library reads to authenticate, so credential-api refuses
// another file before it is saved; whether Google accepts the key is known only when it is used.
func GoogleServiceAccountKey() Field {
	text := map[string]any{"type": "string", "minLength": 1}
	return Field{
		Type:             "string",
		Title:            "Google service account key",
		Description:      "The JSON key file of the Google service account, as Google Cloud downloads it from IAM, Service accounts, Keys.",
		WriteOnly:        true,
		MaxLength:        64 * 1024,
		ContentMediaType: MediaTypeJSON,
		ContentSchema: map[string]any{
			"type":     "object",
			"required": []string{"type", "project_id", "private_key_id", "private_key", "client_email", "token_uri"},
			"properties": map[string]any{
				"type":           map[string]any{"const": "service_account"},
				"project_id":     text,
				"private_key_id": text,
				"private_key":    map[string]any{"type": "string", "pattern": "^-----BEGIN " + pemPrivateKeyLabel + "-----"},
				"client_email":   text,
				"token_uri":      text,
			},
		},
	}
}
