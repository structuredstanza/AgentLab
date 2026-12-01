package manifest

import (
	"strings"
	"testing"
)

func TestValidateRejectsInvalidRegexAndSource(t *testing.T) {
	badRegex := `
id = "bad-re"
name = "Bad Regex"
description = "bad"
category = "recon"
accepts = ["domain"]
requires = ["echo"]
[command]
program = "echo"
args = ["{{ target.value }}"]
timeout_seconds = 10
[emit]
parser = "regex"
pattern = "(?P<unclosed"
`
	if _, err := Parse(badRegex); err == nil {
		t.Fatal("expected invalid emit.pattern to fail Parse")
	}

	badSource := `
id = "bad-src"
name = "Bad Source"
description = "bad"
category = "recon"
accepts = ["domain"]
requires = ["echo"]
[command]
program = "echo"
args = ["{{ target.value }}"]
timeout_seconds = 10
[emit]
parser = "lines"
source = "pipe"
`
	if _, err := Parse(badSource); err == nil {
		t.Fatal("expected invalid emit.source to fail Parse")
	}
}

func TestParseScannerReturnsErrorOnOversizeLine(t *testing.T) {
	m := &Manifest{ID: "t", Emit: Emit{Parser: "jsonl"}}
	huge := `{"k":"` + strings.Repeat("a", 9*1024*1024) + `"}`
	if _, err := m.Parse(huge); err == nil {
		t.Fatal("expected bufio.ErrTooLong on >8MiB line")
	}
}

func TestParseRegexRespectsFieldsFilter(t *testing.T) {
	m := &Manifest{
		ID: "re",
		Emit: Emit{
			Parser:  "regex",
			Pattern: `^(?P<host>\S+)\s+(?P<extra>\S+)$`,
			Fields:  []string{"host"},
		},
	}
	recs, err := m.Parse("a.example secret\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0]["host"] != "a.example" {
		t.Fatalf("recs = %+v", recs)
	}
	if _, hasExtra := recs[0]["extra"]; hasExtra {
		t.Fatalf("extra field leaked past fields filter: %+v", recs[0])
	}
}

func TestParsePreFiltersDedupLimitAndFieldTruncate(t *testing.T) {
	m := &Manifest{
		ID: "jsonl-filter",
		Emit: Emit{
			Parser:        "jsonl",
			Fields:        []string{"host", "title"},
			DedupBy:       "host",
			MaxRecords:    2,
			MaxFieldRunes: 5,
		},
	}
	in := strings.Join([]string{
		`{"host":"a.example","title":"abcdefgh"}`,
		`{"host":"a.example","title":"dup"}`,
		`{"host":"b.example","title":"12345"}`,
		`{"host":"c.example","title":"overflow"}`,
	}, "\n")
	recs, err := m.Parse(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("len(recs) = %d, want 2: %+v", len(recs), recs)
	}
	if recs[0]["title"] != "abcde..." || recs[1]["host"] != "b.example" {
		t.Fatalf("unexpected filtered records: %+v", recs)
	}
}
