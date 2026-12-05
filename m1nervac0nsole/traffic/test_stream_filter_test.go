package traffic

import (
	"encoding/json"
	"errors"
	"testing"
)

func seedTranscript(t *testing.T, tr *Traffic, id string) {
	t.Helper()
	var body []byte
	body = append(body, []byte(wsTranscriptHeader)...)
	frames := []wsFrameLine{
		{Seq: 1, Dir: "c2s", Type: "text", Len: 2, Data: []byte("hi")},
		{Seq: 2, Dir: "s2c", Type: "text", Len: 5, Data: []byte("hello")},
	}
	for _, f := range frames {
		line, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		body = append(body, append(line, '\n')...)
	}
	closeLine, err := json.Marshal(wsCloseLine{Seq: 3, Dir: "c2s", Close: wsClose{Code: 1000}})
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, append(closeLine, '\n')...)
	final, err := json.Marshal(wsFrameLine{Seq: 4, Dir: "s2c", Type: "binary", Len: 1, Data: []byte{0x01}})
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, append(final, '\n')...)
	// A 101 upgrade carries no Content-Type: the transcript magic line is the
	// only signal.
	seedExchange(t, tr, id, "https://ws.example.test/socket", "GET", "GET /socket HTTP/1.1\nHost: ws.example.test\n", nil, "HTTP/1.1 101 Switching Protocols\n", body, "")
}

// TestStreamDirectionFilterKeepsSeqAndMeta: filtering one direction keeps the
// meta row and the recorder-assigned seq values.
func TestStreamDirectionFilterKeepsSeqAndMeta(t *testing.T) {
	tr := openTestTraffic(t)
	seedTranscript(t, tr, "ws-1")

	c2s, total, err := tr.StreamMessages("ws-1", "c2s", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(c2s) != 3 {
		t.Fatalf("c2s total %d rows %d: %+v", total, len(c2s), c2s)
	}
	if c2s[0].Kind != "meta" || c2s[0].Direction != "meta" {
		t.Fatalf("meta row missing or moved: %+v", c2s[0])
	}
	if c2s[1].Seq != 1 || c2s[1].Kind != "frame" || c2s[2].Seq != 3 || c2s[2].Kind != "close" {
		t.Fatalf("c2s seq not preserved: %+v", c2s[1:])
	}

	s2c, total, err := tr.StreamMessages("ws-1", "s2c", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || s2c[1].Seq != 2 || s2c[2].Seq != 4 {
		t.Fatalf("s2c rows = %+v (total %d)", s2c, total)
	}

	all, total, err := tr.StreamMessages("ws-1", "", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if total != 5 || len(all) != 5 {
		t.Fatalf("unfiltered total %d rows %d", total, len(all))
	}

	if _, _, err := tr.StreamMessages("ws-1", "sideways", 0, 10); !errors.Is(err, ErrBadStreamDirection) {
		t.Fatalf("bad direction err = %v", err)
	}
}

// TestStreamDirectionFilterPaging: paging slices the filtered set without
// renumbering.
func TestStreamDirectionFilterPaging(t *testing.T) {
	tr := openTestTraffic(t)
	seedTranscript(t, tr, "ws-2")
	page, total, err := tr.StreamMessages("ws-2", "s2c", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(page) != 1 || page[0].Seq != 2 {
		t.Fatalf("page = %+v total %d", page, total)
	}
}
