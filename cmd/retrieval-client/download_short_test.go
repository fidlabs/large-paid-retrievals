package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

// A probe reports the piece is 13 bytes. The GET returns 3 bytes with its own
// correct Content-Length: 3. The download must not report success.
func TestDownloadCARRejectsCleanlyFramedShortBody(t *testing.T) {
	withDownloadRetryConfig(t, 1, 0)
	const cid = "bafyShortCleanFraming"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "3")
		if _, err := w.Write([]byte("CAR")); err != nil {
			t.Errorf("write short body: %v", err)
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL)
	dir := t.TempDir()
	err := downloadCAR(http.DefaultClient, u, cid, "/piece/"+cid, "", "", dir, 13, noopProgress{}, false, nil)
	if err == nil {
		t.Fatal("download reported success for 3 bytes when the probe size was 13")
	}
	if _, statErr := os.Stat(filepath.Join(dir, cid+".car")); statErr == nil {
		t.Fatal("a short object was saved as the final file")
	}
}
