package destinations

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	for raw, want := range map[string]string{
		"https://api.example.com":                   "https://api.example.com",
		"https://API.Example.COM/v1/messages":       "https://api.example.com",
		"HTTPS://api.example.com/":                  "https://api.example.com",
		"https://api.example.com:443/v1":            "https://api.example.com",
		"https://api.example.com:0443":              "https://api.example.com",
		"https://api.example.com:8443/path":         "https://api.example.com:8443",
		"https://10.0.0.1:8443":                     "https://10.0.0.1:8443",
		"https://[2001:DB8::1]/x":                   "https://[2001:db8::1]",
		"https://[2001:db8::1]:8443":                "https://[2001:db8::1]:8443",
		"provider:Anthropic":                        "provider:Anthropic",
		"provider:AzureOpenAI":                      "provider:AzureOpenAI",
		"provider:" + "A" + strings.Repeat("b", 63): "provider:A" + strings.Repeat("b", 63),
		"endpoint:acme":                             "endpoint:acme",
		"endpoint:org-a":                            "endpoint:org-a",
		"endpoint:" + strings.Repeat("a", 63):       "endpoint:" + strings.Repeat("a", 63),
	} {
		t.Run(raw, func(t *testing.T) {
			got, err := Normalize(raw)
			if err != nil || got != want {
				t.Fatalf("Normalize(%q) = %q, %v; want %q", raw, got, err, want)
			}
			if again, err := Normalize(got); err != nil || again != got {
				t.Fatalf("Normalize(%q) = %q, %v; the stored form is its own stored form", got, again, err)
			}
		})
	}
}

func TestNormalizeRefuses(t *testing.T) {
	for _, raw := range []string{
		"",
		"http://api.example.com",
		"https://",
		"https:api.example.com",
		"https://user@api.example.com",
		"https://user:secret@api.example.com",
		"https://api.example.com?",
		"https://api.example.com/?key=value",
		"https://api.example.com/#fragment",
		"https://api.example.com:",
		"https://api.example.com:0",
		"https://api.example.com:65536",
		"https://api.example.com:https",
		"https://api_example.com",
		"https://api.example.com.",
		"https://bücher.example",
		"https://a,b.example.com",
		"https://[fe80::1%25eth0]",
		"https://" + strings.Repeat("a.", 127) + "aa",
		"api.example.com",
		"provider:",
		"provider:1Password",
		"provider:Open-AI",
		"provider:Open,AI",
		"provider:Anthropic ",
		"provider:A" + strings.Repeat("b", 64),
		"Provider:Anthropic",
		"endpoint:",
		"endpoint:Acme",
		"endpoint:acme.example",
		"endpoint:acme,other",
		"endpoint:-acme",
		"endpoint:" + strings.Repeat("a", 64),
		"model:acme",
	} {
		t.Run(raw, func(t *testing.T) {
			if _, err := Normalize(raw); !errors.Is(err, ErrInvalidDestination) {
				t.Fatalf("Normalize(%q) error = %v, want ErrInvalidDestination", raw, err)
			}
		})
	}
}
