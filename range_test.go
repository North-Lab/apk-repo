package main

import "testing"

func TestParseSingleByteRange(t *testing.T) {
	start, end, err := parseSingleByteRange("bytes=0-0", 12)
	if err != nil || start != 0 || end != 0 {
		t.Fatalf("bytes=0-0: %d-%d %v", start, end, err)
	}
	start, end, err = parseSingleByteRange("bytes=4-", 12)
	if err != nil || start != 4 || end != 11 {
		t.Fatalf("bytes=4-: %d-%d %v", start, end, err)
	}
	start, end, err = parseSingleByteRange("bytes=-3", 12)
	if err != nil || start != 9 || end != 11 {
		t.Fatalf("bytes=-3: %d-%d %v", start, end, err)
	}
	if _, _, err = parseSingleByteRange("bytes=12-20", 12); err == nil {
		t.Fatal("start past EOF should be unsatisfiable")
	}
}

func TestParseContentRange(t *testing.T) {
	start, end, total, ok := parseContentRange("bytes 0-0/123")
	if !ok || start != 0 || end != 0 || total != 123 {
		t.Fatalf("got %d-%d/%d ok=%v", start, end, total, ok)
	}
	if _, _, _, ok = parseContentRange("not-a-range"); ok {
		t.Fatal("expected parse failure")
	}
}
