package client

import (
	"encoding/json"
	"testing"
)

func TestRequestEncodesTheVerbAndTheContentVocabulary(t *testing.T) {
	request := Request{
		RequestID: "request", Person: Person{Issuer: "https://issuer.example.test", Subject: "alice"}, Namespace: "tenant", GenerateName: "key-", Mode: ModeApply, Verb: VerbCreate,
		Fields: Fields{Type: "object", Properties: map[string]Field{"key": {
			Type: "string", WriteOnly: true, ContentMediaType: MediaTypeJSON,
		}}, Required: []string{"key"}},
		Consumers: []Consumer{{Kind: "Example", Name: "x"}},
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	var sent map[string]any
	if err := json.Unmarshal(encoded, &sent); err != nil {
		t.Fatal(err)
	}
	if sent["verb"] != "create" || sent["generateName"] != "key-" {
		t.Fatalf("verb = %v", sent["verb"])
	}
	if consumer := sent["consumers"].([]any)[0].(map[string]any); len(consumer) != 2 {
		t.Fatalf("a consumer is its kind and name only: %v", consumer)
	}
	for _, removed := range []string{"action", "replace", "destinationsOnly", "organization", "destinations", "destinationsInUse", "secret", "name"} {
		if _, found := sent[removed]; found {
			t.Fatalf("%s is not part of the request", removed)
		}
	}
	field := sent["fields"].(map[string]any)["properties"].(map[string]any)["key"].(map[string]any)
	if field["contentMediaType"] != "application/json" {
		t.Fatalf("contentMediaType = %v", field["contentMediaType"])
	}
	if _, exists := field["contentSchema"]; exists {
		t.Fatal("a field without a contentSchema omits it")
	}
	var decoded Request
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	again, err := json.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != string(encoded) {
		t.Fatalf("round trip changed the request:\n%s\n%s", encoded, again)
	}
}

func TestAFieldWithoutContentVocabularyOmitsIt(t *testing.T) {
	encoded, err := json.Marshal(Field{Type: "string", WriteOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != `{"type":"string","writeOnly":true}` {
		t.Fatalf("field = %s", encoded)
	}
}

func TestAContentSchemaIsSentAsGiven(t *testing.T) {
	encoded, err := json.Marshal(Field{Type: "string", WriteOnly: true, ContentMediaType: MediaTypeJSON, ContentSchema: map[string]any{
		"type": "object", "required": []string{"type"}, "properties": map[string]any{"type": map[string]any{"const": "service_account"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != `{"type":"string","writeOnly":true,"contentMediaType":"application/json","contentSchema":{"properties":{"type":{"const":"service_account"}},"required":["type"],"type":"object"}}` {
		t.Fatalf("field = %s", encoded)
	}
}
