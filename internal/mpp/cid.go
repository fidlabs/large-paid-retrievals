package mpp

import (
	"fmt"
	"regexp"
	"strings"

	cid "github.com/ipfs/go-cid"
)

// pieceCIDPattern is the allowlist for a /piece/<cid> path segment.
// It is intentionally narrower than a decoded IPFS CID: one segment, no
// separators that could change the upstream path or query.
var pieceCIDPattern = regexp.MustCompile(`^[a-zA-Z0-9._:-]{8,256}$`)

// ValidPieceCID reports whether s may be used as the path segment of /piece/<cid>.
// The segment must match the charset allowlist and decode as an IPFS CID so junk
// paths do not trigger Hyperion or reach upstream as /piece/<garbage>.
func ValidPieceCID(s string) bool {
	if !pieceCIDPattern.MatchString(s) {
		return false
	}
	_, err := cid.Decode(s)
	return err == nil
}

func validateIPFSCID(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return ErrInvalidHeader
	}
	if _, err := cid.Decode(s); err != nil {
		return fmt.Errorf("%w: invalid ipfs cid", ErrInvalidHeader)
	}
	return nil
}
