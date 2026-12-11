package oci

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// TestGetRefreshesExpiredBearer reproduces the large-image failure: a previously
// obtained bearer token expires mid-copy, so a later blob GET 401s while a (stale)
// bearer is set. get() must re-auth on that 401 (not only when bearer=="") and retry.
func TestGetRefreshesExpiredBearer(t *testing.T) {
	var realm string
	var blobHits, tokenHits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/token"):
			atomic.AddInt32(&tokenHits, 1)
			_, _ = w.Write([]byte(`{"token":"fresh-token"}`))
		case strings.Contains(r.URL.Path, "/blobs/"):
			atomic.AddInt32(&blobHits, 1)
			if r.Header.Get("Authorization") != "Bearer fresh-token" {
				// stale/missing token -> 401 with a Bearer challenge pointing at /token
				w.Header().Set("Www-Authenticate", `Bearer realm="`+realm+`",service="test",scope="repository:x:pull"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("blob"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	realm = srv.URL + "/token"

	c := NewWithOptions(Options{Plain: true})
	ref, err := ParseRef(strings.TrimPrefix(srv.URL, "http://") + "/x:latest")
	if err != nil {
		t.Fatalf("ParseRef: %v", err)
	}
	// Pass a STALE non-empty bearer — the pre-fix code would not refresh and return 401.
	resp, tok, err := c.get(ref, c.blobURL(ref, "sha256:deadbeef"), "", "stale-token")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after token refresh, got %d", resp.StatusCode)
	}
	if tok != "fresh-token" {
		t.Errorf("expected refreshed token to be returned, got %q", tok)
	}
	if atomic.LoadInt32(&tokenHits) == 0 {
		t.Error("token endpoint was never hit — refresh did not happen")
	}
	if atomic.LoadInt32(&blobHits) < 2 {
		t.Errorf("expected blob to be retried (>=2 hits), got %d", blobHits)
	}
}
