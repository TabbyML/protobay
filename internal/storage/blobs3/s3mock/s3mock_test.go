package s3mock

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

func doReq(t *testing.T, method, url string, body []byte, headers map[string]string) (*http.Response, string) {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return resp, string(data)
}

func TestS3MockAuthRequired(t *testing.T) {
	srv := New()
	defer srv.Close()
	srv.CreateBucket("b")

	resp, body := doReq(t, http.MethodGet, srv.URL()+"/b/k", nil, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if !strings.Contains(body, "<Code>AccessDenied</Code>") {
		t.Fatalf("body = %q, want AccessDenied XML", body)
	}
}

func TestS3MockBucketAndObjectLifecycle(t *testing.T) {
	srv := New()
	defer srv.Close()
	auth := map[string]string{"Authorization": "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20250101/us-east-1/s3/aws4_request"}

	// Missing bucket on HEAD.
	resp, body := doReq(t, http.MethodHead, srv.URL()+"/missing", nil, auth)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("HEAD missing bucket = %d, want 404", resp.StatusCode)
	}
	if body != "" {
		t.Fatalf("HEAD response had non-empty body: %q", body)
	}

	// Missing bucket on GET returns NoSuchBucket XML.
	resp, body = doReq(t, http.MethodGet, srv.URL()+"/missing/k", nil, auth)
	if resp.StatusCode != http.StatusNotFound || !strings.Contains(body, "<Code>NoSuchBucket</Code>") {
		t.Fatalf("GET missing bucket = %d %q", resp.StatusCode, body)
	}

	srv.CreateBucket("blobs")

	// Existing bucket HEAD succeeds.
	resp, _ = doReq(t, http.MethodHead, srv.URL()+"/blobs", nil, auth)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD existing bucket = %d, want 200", resp.StatusCode)
	}

	// Missing key returns NoSuchKey XML on GET and 404 empty on HEAD.
	resp, body = doReq(t, http.MethodGet, srv.URL()+"/blobs/a/b", nil, auth)
	if resp.StatusCode != http.StatusNotFound || !strings.Contains(body, "<Code>NoSuchKey</Code>") {
		t.Fatalf("GET missing key = %d %q", resp.StatusCode, body)
	}
	resp, body = doReq(t, http.MethodHead, srv.URL()+"/blobs/a/b", nil, auth)
	if resp.StatusCode != http.StatusNotFound || body != "" {
		t.Fatalf("HEAD missing key = %d %q", resp.StatusCode, body)
	}

	// PUT, HEAD, GET object.
	resp, _ = doReq(t, http.MethodPut, srv.URL()+"/blobs/shake256/ab/obj", []byte("hello"), auth)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("ETag") == "" {
		t.Fatalf("PUT = %d ETag=%q", resp.StatusCode, resp.Header.Get("ETag"))
	}
	resp, _ = doReq(t, http.MethodHead, srv.URL()+"/blobs/shake256/ab/obj", nil, auth)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Length") != "5" {
		t.Fatalf("HEAD = %d Content-Length=%q", resp.StatusCode, resp.Header.Get("Content-Length"))
	}
	resp, body = doReq(t, http.MethodGet, srv.URL()+"/blobs/shake256/ab/obj", nil, auth)
	if resp.StatusCode != http.StatusOK || body != "hello" {
		t.Fatalf("GET = %d %q, want 200 hello", resp.StatusCode, body)
	}

	objs := srv.Objects()
	if got := string(objs["shake256/ab/obj"]); got != "hello" {
		t.Fatalf("Objects()[shake256/ab/obj] = %q, want hello", got)
	}
	// Mutating returned snapshot must not affect server state.
	objs["shake256/ab/obj"][0] = 'X'
	if got := string(srv.BucketObjects("blobs")["shake256/ab/obj"]); got != "hello" {
		t.Fatalf("server state mutated via snapshot: %q", got)
	}

	counts := srv.Counts()
	if counts.HeadBucket != 2 || counts.PutObject != 1 || counts.GetObject != 3 || counts.HeadObject != 2 {
		t.Fatalf("unexpected counts: %+v", counts)
	}
	if !strings.Contains(srv.LastAuthorization(), "AKIAEXAMPLE") {
		t.Fatalf("LastAuthorization = %q, want AKIAEXAMPLE", srv.LastAuthorization())
	}
	if srv.SawChecksumOrChunked() {
		t.Fatal("SawChecksumOrChunked = true, want false")
	}
}

func TestS3MockRejectsChecksumAndChunkedHeaders(t *testing.T) {
	cases := []struct {
		name   string
		header string
		value  string
	}{
		{"aws-chunked", "Content-Encoding", "aws-chunked"},
		{"streaming-sha", "X-Amz-Content-Sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"},
		{"trailer", "X-Amz-Trailer", "x-amz-checksum-crc32"},
		{"sdk-checksum-alg", "X-Amz-Sdk-Checksum-Algorithm", "CRC32"},
		{"checksum-header", "X-Amz-Checksum-Crc32", "AAAAAA=="},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := New()
			defer srv.Close()
			srv.CreateBucket("b")
			resp, _ := doReq(t, http.MethodPut, srv.URL()+"/b/k", []byte("x"), map[string]string{
				"Authorization": "AWS4-HMAC-SHA256 Credential=test",
				tc.header:       tc.value,
			})
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", resp.StatusCode)
			}
			if !srv.SawChecksumOrChunked() {
				t.Fatal("SawChecksumOrChunked = false, want true")
			}
		})
	}
}
