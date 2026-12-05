package db

import (
	"context"
	"testing"
)

// A finding re-described with a different name (case, punctuation, digits) but
// the same class and assets is flagged as a duplicate of the earlier row - never
// merged into it - and an exact repeat still folds.
func TestFuzzyDuplicateFindingFlagged(t *testing.T) {
	d := memoryTestDB(t)
	task := memoryTask(t, d)
	es := d.Exploration(task.ExplorationID)
	ctx := context.Background()

	first, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "sql injection", Name: "SQL injection in id=1", Severity: SeverityHigh,
		Summary: "login form is injectable", Evidence: "poc", Counterevidence: "WAF blocked the second payload",
		ConfidenceRationale: "observed UNION output in the response",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !first.Created || first.DuplicateOf != 0 {
		t.Fatalf("first finding = created %v duplicate_of %d", first.Created, first.DuplicateOf)
	}
	var counter, rationale string
	if err := d.QueryRow(`SELECT counterevidence, confidence_rationale FROM findings WHERE id=$1`, first.FindingID).Scan(&counter, &rationale); err != nil {
		t.Fatal(err)
	}
	if counter == "" || rationale == "" {
		t.Fatalf("counterevidence/rationale not persisted: %q / %q", counter, rationale)
	}

	second, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "SQL injection", Name: "SQL Injection in id 2", Severity: SeverityHigh,
		Summary: "same injectable parameter", Evidence: "poc two",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !second.Created {
		t.Fatal("a differently-named finding was folded instead of kept")
	}
	if second.DuplicateOf != first.FindingID {
		t.Fatalf("duplicate_of = %d, want the earlier finding %d", second.DuplicateOf, first.FindingID)
	}
	var flagged int64
	if err := d.QueryRow(`SELECT COALESCE(duplicate_of,0) FROM findings WHERE id=$1`, second.FindingID).Scan(&flagged); err != nil || flagged != first.FindingID {
		t.Fatalf("stored duplicate_of = %d err=%v, want %d", flagged, err, first.FindingID)
	}

	// A different class is a different defect, even with the same name shape.
	other, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "xss", Name: "SQL injection in id 3", Severity: SeverityHigh, Summary: "s",
	})
	if err != nil {
		t.Fatal(err)
	}
	if other.DuplicateOf != 0 {
		t.Fatalf("a different vuln class was flagged as duplicate_of %d", other.DuplicateOf)
	}

	// An exact repeat still folds into the named row.
	again, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "sql injection", Name: "SQL injection in id=1", Severity: SeverityHigh, Summary: "refreshed",
	})
	if err != nil {
		t.Fatal(err)
	}
	if again.Created || again.FindingID != first.FindingID {
		t.Fatalf("exact repeat = created %v finding %d, want fold into %d", again.Created, again.FindingID, first.FindingID)
	}
}
