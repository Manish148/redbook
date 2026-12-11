package etcdbackup

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// listKeys previously stopped at the first page and silently returned a
// partial listing whenever IsTruncated was true — this drives a fake
// ListObjectsV2 endpoint returning 3 pages to prove every key across every
// page is now returned, not just page one. Doesn't need real S3/MinIO: the
// fake server doesn't validate the SigV4 signature, only serves XML.
func TestListKeysFollowsContinuationTokenAcrossPages(t *testing.T) {
	const totalKeys = 25
	const pageSize = 10

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := r.URL.Query().Get("continuation-token")
		start := 0
		if token != "" {
			n, err := strconv.Atoi(token)
			if err != nil {
				t.Errorf("unexpected continuation-token %q", token)
			}
			start = n
		}
		end := start + pageSize
		truncated := end < totalKeys
		if end > totalKeys {
			end = totalKeys
		}

		var contents strings.Builder
		for i := start; i < end; i++ {
			fmt.Fprintf(&contents, "<Contents><Key>backup-%03d</Key></Contents>", i)
		}
		nextToken := ""
		if truncated {
			nextToken = fmt.Sprintf("<NextContinuationToken>%d</NextContinuationToken>", end)
		}
		fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult><IsTruncated>%t</IsTruncated>%s%s</ListBucketResult>`,
			truncated, contents.String(), nextToken)
	}))
	defer srv.Close()

	s := S3Target{
		// srv.URL already carries its own http:// prefix — kept verbatim
		// (not stripped) since Endpoint's scheme now comes from an explicit
		// prefix, not from Insecure (which only controls TLS verification).
		Endpoint: srv.URL, Bucket: "test-bucket",
		Region: "us-east-1", AccessKey: "ak", SecretKey: "sk", PathStyle: true,
	}
	keys, err := listKeys(s, "")
	if err != nil {
		t.Fatalf("listKeys: %v", err)
	}
	if len(keys) != totalKeys {
		t.Fatalf("got %d keys across pages, want %d (pagination stopped early)", len(keys), totalKeys)
	}
	for i := 0; i < totalKeys; i++ {
		want := fmt.Sprintf("backup-%03d", i)
		if keys[i] != want {
			t.Errorf("key[%d] = %q, want %q", i, keys[i], want)
		}
	}
}

// If the server claims IsTruncated but gives no way to get the next page,
// that must surface as an error, never as a silently-incomplete result.
func TestListKeysErrorsOnTruncatedWithoutToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>only-key</Key></Contents></ListBucketResult>`)
	}))
	defer srv.Close()

	s := S3Target{
		// srv.URL already carries its own http:// prefix — kept verbatim
		// (not stripped) since Endpoint's scheme now comes from an explicit
		// prefix, not from Insecure (which only controls TLS verification).
		Endpoint: srv.URL, Bucket: "test-bucket",
		Region: "us-east-1", AccessKey: "ak", SecretKey: "sk", PathStyle: true,
	}
	if _, err := listKeys(s, ""); err == nil {
		t.Error("expected an error when IsTruncated=true but no NextContinuationToken is given")
	}
}
