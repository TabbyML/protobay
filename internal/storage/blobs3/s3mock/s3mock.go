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
	"strconv"
	"strings"
	"sync"
)

// Counts tracks the number of S3 requests handled by a Server.
type Counts struct {
	HeadBucket int
	PutObject  int
	GetObject  int
	HeadObject int
	Total      int
}

type xmlError struct {
	XMLName xml.Name `xml:"Error"`
	Code    string   `xml:"Code"`
	Message string   `xml:"Message"`
}

// Server is an in-memory, path-style S3 HTTP mock server.
type Server struct {
	httpServer *httptest.Server

	mu                   sync.RWMutex
	buckets              map[string]map[string][]byte
	counts               Counts
	lastAuth             string
	sawChecksumOrChunked bool
}

// New starts and returns a new in-memory path-style S3 mock server.
// Callers must invoke Close when finished.
func New() *Server {
	s := &Server{
		buckets: make(map[string]map[string][]byte),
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
		s.buckets[name] = make(map[string][]byte)
	}
}

// Objects returns a snapshot copy of all stored objects keyed by their object key.
func (s *Server) Objects() map[string][]byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string][]byte)
	for _, objs := range s.buckets {
		for k, v := range objs {
			out[k] = bytes.Clone(v)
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
		out[k] = bytes.Clone(v)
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
	if r.Method != http.MethodHead {
		writeError(w, r.Method, http.StatusMethodNotAllowed, "MethodNotAllowed", "Only HEAD is supported on buckets.")
		return
	}
	s.mu.Lock()
	s.counts.HeadBucket++
	_, ok := s.buckets[bucket]
	s.mu.Unlock()

	if !ok {
		writeError(w, r.Method, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.")
		return
	}
	w.WriteHeader(http.StatusOK)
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
		objs[key] = bytes.Clone(body)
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
			data, keyOK = objs[key]
			if keyOK {
				data = bytes.Clone(data)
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
			var data []byte
			data, keyOK = objs[key]
			if keyOK {
				size = len(data)
				sum = etag(data)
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
