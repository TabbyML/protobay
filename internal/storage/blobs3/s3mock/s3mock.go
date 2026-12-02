// Package s3mock provides an in-memory, path-style S3 HTTP server backed by
// net/http/httptest for unit and end-to-end tests. It uses the Go standard
// library only.
package s3mock

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Counts tracks the number of S3 requests handled by a Server.
type Counts struct {
	HeadBucket    int
	PutObject     int
	GetObject     int
	HeadObject    int
	DeleteObject  int
	ListObjectsV2 int
	Total         int
}

// object is one stored object with the metadata returned by ListObjectsV2.
type object struct {
	data     []byte
	modified time.Time
}

type xmlError struct {
	XMLName xml.Name `xml:"Error"`
	Code    string   `xml:"Code"`
	Message string   `xml:"Message"`
}

// listBucketResult is the ListObjectsV2 (list-type=2) response body.
type listBucketResult struct {
	XMLName               xml.Name     `xml:"ListBucketResult"`
	Xmlns                 string       `xml:"xmlns,attr,omitempty"`
	Name                  string       `xml:"Name"`
	Prefix                string       `xml:"Prefix"`
	KeyCount              int          `xml:"KeyCount"`
	MaxKeys               int          `xml:"MaxKeys"`
	IsTruncated           bool         `xml:"IsTruncated"`
	NextContinuationToken string       `xml:"NextContinuationToken,omitempty"`
	Contents              []listObject `xml:"Contents"`
}

type listObject struct {
	Key          string `xml:"Key"`
	LastModified string `xml:"LastModified"`
	ETag         string `xml:"ETag"`
	Size         int    `xml:"Size"`
	StorageClass string `xml:"StorageClass"`
}

// Server is an in-memory, path-style S3 HTTP mock server.
type Server struct {
	httpServer *httptest.Server

	mu                   sync.RWMutex
	buckets              map[string]map[string]object
	counts               Counts
	lastAuth             string
	sawChecksumOrChunked bool
}

// New starts and returns a new in-memory path-style S3 mock server.
// Callers must invoke Close when finished.
func New() *Server {
	s := &Server{
		buckets: make(map[string]map[string]object),
	}
	s.httpServer = httptest.NewServer(http.HandlerFunc(s.serveHTTP))
	return s
}

// URL returns the base HTTP URL of the mock server.
func (s *Server) URL() string {
	return s.httpServer.URL
}

// Close shuts down the underlying httptest.Server.
func (s *Server) Close() {
	s.httpServer.Close()
}

// CreateBucket ensures a bucket with the given name exists in the mock server.
func (s *Server) CreateBucket(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.buckets[name]; !ok {
		s.buckets[name] = make(map[string]object)
	}
}

// Objects returns a snapshot copy of all stored objects keyed by their object key.
func (s *Server) Objects() map[string][]byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string][]byte)
	for _, objs := range s.buckets {
		for k, v := range objs {
			out[k] = bytes.Clone(v.data)
		}
	}
	return out
}

// BucketObjects returns a snapshot copy of all stored objects in bucket.
func (s *Server) BucketObjects(bucket string) map[string][]byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string][]byte)
	for k, v := range s.buckets[bucket] {
		out[k] = bytes.Clone(v.data)
	}
	return out
}

// Counts returns a snapshot of request counters.
func (s *Server) Counts() Counts {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.counts
}

// LastAuthorization returns the most recent Authorization header seen.
func (s *Server) LastAuthorization() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastAuth
}

// SawChecksumOrChunked reports whether any request carried aws-chunked
// encoding, streaming payload trailers, or x-amz-checksum-* headers.
func (s *Server) SawChecksumOrChunked() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sawChecksumOrChunked
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.counts.Total++
	s.mu.Unlock()

	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		writeError(w, r.Method, http.StatusForbidden, "AccessDenied", "Missing Authorization header.")
		return
	}
	s.mu.Lock()
	s.lastAuth = authHeader
	s.mu.Unlock()

	if reason, bad := hasDisallowedChecksumOrChunked(r.Header); bad {
		s.mu.Lock()
		s.sawChecksumOrChunked = true
		s.mu.Unlock()
		writeError(w, r.Method, http.StatusBadRequest, "InvalidRequest", reason)
		return
	}

	trimmed := strings.TrimPrefix(r.URL.Path, "/")
	bucket, key, hasSlash := strings.Cut(trimmed, "/")
	if bucket == "" {
		writeError(w, r.Method, http.StatusBadRequest, "InvalidRequest", "Missing bucket name.")
		return
	}

	if !hasSlash || key == "" {
		s.handleBucket(w, r, bucket)
		return
	}
	s.handleObject(w, r, bucket, key)
}

func (s *Server) handleBucket(w http.ResponseWriter, r *http.Request, bucket string) {
	switch r.Method {
	case http.MethodHead:
		s.mu.Lock()
		s.counts.HeadBucket++
		_, ok := s.buckets[bucket]
		s.mu.Unlock()
		if !ok {
			writeError(w, r.Method, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.")
			return
		}
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		s.handleList(w, r, bucket)
	default:
		writeError(w, r.Method, http.StatusMethodNotAllowed, "MethodNotAllowed", "Only HEAD and list-type=2 GET are supported on buckets.")
	}
}

// handleList implements the ListObjectsV2 (list-type=2) subset used by blobs3:
// prefix filtering and continuation-token pagination.
func (s *Server) handleList(w http.ResponseWriter, r *http.Request, bucket string) {
	q := r.URL.Query()
	if q.Get("list-type") != "2" {
		writeError(w, r.Method, http.StatusBadRequest, "InvalidRequest", "Only list-type=2 is supported.")
		return
	}

	s.mu.Lock()
	s.counts.ListObjectsV2++
	objs, ok := s.buckets[bucket]
	snapshot := make(map[string]object, len(objs))
	for k, v := range objs {
		snapshot[k] = v
	}
	s.mu.Unlock()
	if !ok {
		writeError(w, r.Method, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.")
		return
	}

	prefix := q.Get("prefix")
	maxKeys := 1000
	if v := q.Get("max-keys"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			maxKeys = n
		}
	}
	keys := make([]string, 0, len(snapshot))
	for k := range snapshot {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)

	start := 0
	if token := q.Get("continuation-token"); token != "" {
		start = sort.SearchStrings(keys, token)
		if start < len(keys) && keys[start] == token {
			start++
		}
	}
	end := min(start+maxKeys, len(keys))
	page := keys[start:end]

	result := listBucketResult{
		Xmlns:       "http://s3.amazonaws.com/doc/2006-03-01/",
		Name:        bucket,
		Prefix:      prefix,
		KeyCount:    len(page),
		MaxKeys:     maxKeys,
		IsTruncated: end < len(keys),
	}
	for _, k := range page {
		o := snapshot[k]
		result.Contents = append(result.Contents, listObject{
			Key:          k,
			LastModified: o.modified.UTC().Format("2006-01-02T15:04:05.000Z"),
			ETag:         etag(o.data),
			Size:         len(o.data),
			StorageClass: "STANDARD",
		})
	}
	if result.IsTruncated && len(page) > 0 {
		result.NextContinuationToken = page[len(page)-1]
	}

	payload, _ := xml.Marshal(result)
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(payload)
}

func (s *Server) handleObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	switch r.Method {
	case http.MethodPut:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeError(w, r.Method, http.StatusBadRequest, "InvalidRequest", fmt.Sprintf("Read body: %v", err))
			return
		}
		s.mu.Lock()
		s.counts.PutObject++
		objs, ok := s.buckets[bucket]
		if !ok {
			s.mu.Unlock()
			writeError(w, r.Method, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.")
			return
		}
		objs[key] = object{data: bytes.Clone(body), modified: time.Now().UTC()}
		s.mu.Unlock()

		w.Header().Set("ETag", etag(body))
		w.WriteHeader(http.StatusOK)

	case http.MethodGet:
		s.mu.Lock()
		s.counts.GetObject++
		objs, bucketOK := s.buckets[bucket]
		var data []byte
		var keyOK bool
		if bucketOK {
			stored, found := objs[key]
			if found {
				keyOK = true
				data = bytes.Clone(stored.data)
			}
		}
		s.mu.Unlock()

		if !bucketOK {
			writeError(w, r.Method, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.")
			return
		}
		if !keyOK {
			writeError(w, r.Method, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Header().Set("ETag", etag(data))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)

	case http.MethodHead:
		s.mu.Lock()
		s.counts.HeadObject++
		objs, bucketOK := s.buckets[bucket]
		var size int
		var sum string
		var keyOK bool
		if bucketOK {
			stored, found := objs[key]
			if found {
				keyOK = true
				size = len(stored.data)
				sum = etag(stored.data)
			}
		}
		s.mu.Unlock()

		if !bucketOK {
			writeError(w, r.Method, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.")
			return
		}
		if !keyOK {
			writeError(w, r.Method, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(size))
		w.Header().Set("ETag", sum)
		w.WriteHeader(http.StatusOK)

	case http.MethodDelete:
		s.mu.Lock()
		s.counts.DeleteObject++
		objs, bucketOK := s.buckets[bucket]
		if bucketOK {
			delete(objs, key)
		}
		s.mu.Unlock()
		if !bucketOK {
			writeError(w, r.Method, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.")
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		writeError(w, r.Method, http.StatusMethodNotAllowed, "MethodNotAllowed", "Unsupported method.")
	}
}

func hasDisallowedChecksumOrChunked(h http.Header) (string, bool) {
	for _, v := range h.Values("Content-Encoding") {
		if strings.Contains(strings.ToLower(v), "aws-chunked") {
			return "aws-chunked Content-Encoding is not supported", true
		}
	}
	if sha := h.Get("X-Amz-Content-Sha256"); strings.HasPrefix(strings.ToUpper(sha), "STREAMING-") {
		return "streaming X-Amz-Content-Sha256 is not supported", true
	}
	if h.Get("X-Amz-Trailer") != "" {
		return "X-Amz-Trailer is not supported", true
	}
	if h.Get("X-Amz-Sdk-Checksum-Algorithm") != "" {
		return "X-Amz-Sdk-Checksum-Algorithm is not supported", true
	}
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-amz-checksum-") {
			return fmt.Sprintf("checksum header %s is not supported", k), true
		}
	}
	return "", false
}

func etag(data []byte) string {
	sum := md5.Sum(data)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func writeError(w http.ResponseWriter, method string, status int, code, message string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	if method == http.MethodHead {
		return
	}
	payload, _ := xml.Marshal(xmlError{Code: code, Message: message})
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(payload)
}
