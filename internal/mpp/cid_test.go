package mpp

import (
	"strings"
	"testing"
)

func TestValidPieceCID(t *testing.T) {
	t.Parallel()
	if !ValidPieceCID("bafkreidde4sfyosf2pm6u4vxb65wogjg464a6y6tcg75opo6q5wv34bley") {
		t.Fatal("expected valid CID")
	}
	if !ValidPieceCID("baga6ea4seaqnhyk3yemnz3mhbfuvqe6jaknhhwtqc633pobzs5adasnwnfgyuli") {
		t.Fatal("expected valid piece CID")
	}
	for _, bad := range []string{
		"",
		"short",
		"bafytestpiece",
		"baga6ea4seaqabc",
		"not-a-cid-but-long-enough",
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
