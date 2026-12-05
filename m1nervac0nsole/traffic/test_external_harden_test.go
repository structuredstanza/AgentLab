package traffic

import (
	"path/filepath"
	"testing"
)

// The ingest endpoint renders a capture back into raw HTTP text, so a crafted
// method or header value would forge additional header lines.
func TestRecordExternalRejectsControlCharacters(t *testing.T) {
	tr, err := OpenWithTransport(filepath.Join(t.TempDir(), "traffic"), ":0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	base := ExternalExchange{Method: "GET", URL: "https://example.test/a", Status: 200}
	if err := tr.RecordExternal(base); err != nil {
		t.Fatalf("valid capture refused: %v", err)
	}
	cases := map[string]ExternalExchange{
		"method injection": {Method: "GET\r\nX-Evil: 1", URL: "https://example.test/b"},
		"header name":      {Method: "GET", URL: "https://example.test/c", RequestHeaders: map[string]string{"X-Bad\r\nInjected": "1"}},
		"header value":     {Method: "GET", URL: "https://example.test/d", ResponseHeaders: map[string]string{"X-Test": "a\r\nInjected: 1"}},
		"nul value":        {Method: "GET", URL: "https://example.test/e", RequestHeaders: map[string]string{"X-Test": "a\x00b"}},
	}
	for name, exchange := range cases {
		if err := tr.RecordExternal(exchange); err == nil {
			t.Fatalf("%s: unsafe capture was accepted", name)
		}
	}
}
