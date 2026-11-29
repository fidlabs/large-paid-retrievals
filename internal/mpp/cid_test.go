package mpp

import (
	"strings"
	"testing"
)

func TestValidPieceCID(t *testing.T) {
	t.Parallel()
	if !ValidPieceCID("bafytestpiece") {
		t.Fatal("expected allowlisted segment")
	}
	for _, bad := range []string{
		"",
		"short",
		"abc/defghij",
		"has space!",
		strings.Repeat("a", 257),
		"cid?query=1",
	} {
		if ValidPieceCID(bad) {
			t.Fatalf("accepted %q", bad)
		}
	}
}
