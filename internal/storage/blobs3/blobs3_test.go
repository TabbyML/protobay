package blobs3

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/icycodes/protobay/internal/storage"
	"github.com/icycodes/protobay/internal/storage/blobs3/s3mock"
	"github.com/icycodes/protobay/internal/storage/storetest"
)

func keyOf(content []byte) string {
	return hex.EncodeToString(sha3.SumSHAKE256(content, 64))
}

func newTestStore(t *testing.T, opts ...func(*Options)) (*Store, *s3mock.Server) {
	t.Helper()
	mock := s3mock.New()
	t.Cleanup(mock.Close)
	mock.CreateBucket("protobay-blobs")

	cfg := Options{
		Bucket:          "protobay-blobs",
		Region:          "us-east-1",
		Endpoint:        mock.URL(),
		UsePathStyle:    true,
		AccessKeyID:     "AKIAUNITTEST1234",
		SecretAccessKey: "super-secret-value-never-log",
	}
	for _, fn := range opts {
		fn(&cfg)
	}

	s, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s, mock
}

func TestNewValidation(t *testing.T) {
	ctx := context.Background()
	if _, err := New(ctx, Options{}); err == nil {
		t.Fatal("New with empty bucket succeeded, want error")
	}
	if _, err := New(ctx, Options{Bucket: "b", AccessKeyID: "only-key"}); err == nil {
		t.Fatal("New with only AccessKeyID succeeded, want error")
	}
	if _, err := New(ctx, Options{Bucket: "b", SecretAccessKey: "only-secret"}); err == nil {
		t.Fatal("New with only SecretAccessKey succeeded, want error")
	}
}

func TestPutGetHasRoundTrip(t *testing.T) {
	ctx := context.Background()
	s, mock := newTestStore(t)
	content := []byte("syntax = \"proto3\";\npackage acme.v1;\n")
	key := keyOf(content)

	if has, err := s.Has(ctx, key); err != nil || has {
		t.Fatalf("Has before Put = %v, %v; want false, nil", has, err)
	}
	if err := s.Put(ctx, key, content); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := s.Get(ctx, key)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("Get = %q, want %q", got, content)
	}
	if has, err := s.Has(ctx, key); err != nil || !has {
		t.Fatalf("Has after Put = %v, %v; want true, nil", has, err)
	}

	wantKey := "shake256/" + key[:2] + "/" + key
	objs := mock.Objects()
	if len(objs) != 1 || !bytes.Equal(objs[wantKey], content) {
		t.Fatalf("mock objects = %v, want single key %s", objs, wantKey)
	}
	if mock.SawChecksumOrChunked() {
		t.Fatal("mock saw disallowed checksum/chunked headers")
	}
	if !strings.Contains(mock.LastAuthorization(), "AKIAUNITTEST1234") {
		t.Fatalf("LastAuthorization = %q, want static access key ID", mock.LastAuthorization())
	}
}

func TestPutEmptyContent(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)
	key := keyOf(nil)
	if err := s.Put(ctx, key, nil); err != nil {
		t.Fatalf("Put empty: %v", err)
	}
	got, err := s.Get(ctx, key)
	if err != nil || len(got) != 0 {
		t.Fatalf("Get empty = %q, %v; want empty, nil", got, err)
	}
}

func TestPutIdempotent(t *testing.T) {
	ctx := context.Background()
	s, mock := newTestStore(t)
	content := []byte("idempotent-blob")
	key := keyOf(content)

	if err := s.Put(ctx, key, content); err != nil {
		t.Fatalf("first Put: %v", err)
	}
	if err := s.Put(ctx, key, content); err != nil {
		t.Fatalf("second Put: %v", err)
	}
	got, err := s.Get(ctx, key)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("Get = %q, %v; want %q", got, err, content)
	}
	if len(mock.Objects()) != 1 {
		t.Fatalf("objects count = %d, want 1", len(mock.Objects()))
	}
}

func TestPutDigestMismatchWritesNothing(t *testing.T) {
	ctx := context.Background()
	s, mock := newTestStore(t)
	wrongKey := keyOf([]byte("a"))

	for _, badKey := range []string{
		wrongKey,
		"not-hex",
		"../../etc/passwd",
		strings.ToUpper(keyOf([]byte("b"))),
	} {
		if err := s.Put(ctx, badKey, []byte("b")); !errors.Is(err, storage.ErrDigestMismatch) {
			t.Fatalf("Put(%q) err = %v, want ErrDigestMismatch", badKey, err)
		}
	}
	if len(mock.Objects()) != 0 {
		t.Fatalf("mock has %d objects after mismatched Puts, want 0", len(mock.Objects()))
	}
	if mock.Counts().PutObject != 0 {
		t.Fatalf("PutObject count = %d, want 0", mock.Counts().PutObject)
	}
}

func TestGetAndHasNotFoundAndInvalidKeys(t *testing.T) {
	ctx := context.Background()
	s, mock := newTestStore(t)

	missing := keyOf([]byte("does-not-exist"))
	if _, err := s.Get(ctx, missing); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("Get missing err = %v, want ErrNotFound", err)
	}
	if has, err := s.Has(ctx, missing); err != nil || has {
		t.Fatalf("Has missing = %v, %v; want false, nil", has, err)
	}

	countsBeforeInvalid := mock.Counts()
	for _, invalid := range []string{
		"",
		"zz",
		"../../etc/passwd",
		"../shake256/ab/" + missing,
		strings.ToUpper(missing),
	} {
		if _, err := s.Get(ctx, invalid); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("Get(%q) err = %v, want ErrNotFound", invalid, err)
		}
		if has, err := s.Has(ctx, invalid); err != nil || has {
			t.Fatalf("Has(%q) = %v, %v; want false, nil", invalid, has, err)
		}
	}
	if mock.Counts() != countsBeforeInvalid {
		t.Fatalf("invalid keys triggered S3 requests: before=%+v after=%+v", countsBeforeInvalid, mock.Counts())
	}
}

func TestPrefixNormalization(t *testing.T) {
	cases := []struct {
		name       string
		prefix     string
		wantPrefix string
	}{
		{"empty", "", "shake256/"},
		{"slash-only", "/", "shake256/"},
		{"bare", "prefix", "prefix/shake256/"},
		{"leading-slash", "/prefix", "prefix/shake256/"},
		{"trailing-slash", "prefix/", "prefix/shake256/"},
		{"nested", "/org/protobay/blobs/", "org/protobay/blobs/shake256/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			s, mock := newTestStore(t, func(o *Options) {
				o.Prefix = tc.prefix
			})
			content := []byte("prefix-test-" + tc.name)
			key := keyOf(content)
			if err := s.Put(ctx, key, content); err != nil {
				t.Fatalf("Put: %v", err)
			}
			wantObjKey := tc.wantPrefix + key[:2] + "/" + key
			objs := mock.Objects()
			if !bytes.Equal(objs[wantObjKey], content) {
				t.Fatalf("expected object at %q, got keys %v", wantObjKey, mapKeys(objs))
			}
			got, err := s.Get(ctx, key)
			if err != nil || !bytes.Equal(got, content) {
				t.Fatalf("Get: %v", err)
			}
			if has, err := s.Has(ctx, key); err != nil || !has {
				t.Fatalf("Has = %v, %v; want true, nil", has, err)
			}
		})
	}
}

func TestPingAndMissingBucket(t *testing.T) {
	ctx := context.Background()
	s, mock := newTestStore(t)
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("Ping existing bucket: %v", err)
	}
	if mock.Counts().HeadBucket != 1 {
		t.Fatalf("HeadBucket count = %d, want 1", mock.Counts().HeadBucket)
	}

	const secret = "top-secret-key-must-not-leak"
	missing, err := New(ctx, Options{
		Bucket:          "nonexistent-bucket",
		Region:          "us-east-1",
		Endpoint:        mock.URL(),
		UsePathStyle:    true,
		AccessKeyID:     "AKIAMISSING",
		SecretAccessKey: secret,
	})
	if err != nil {
		t.Fatalf("New missing bucket: %v", err)
	}
	err = missing.Ping(ctx)
	if err == nil {
		t.Fatal("Ping missing bucket succeeded, want error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("Ping error leaked secret key: %v", err)
	}
	// Get against a missing bucket must surface the error, not ErrNotFound.
	if _, err := missing.Get(ctx, keyOf([]byte("x"))); err == nil || errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("Get on missing bucket = %v, want non-ErrNotFound error", err)
	}
}

func TestWhenRequiredDisablesChecksums(t *testing.T) {
	ctx := context.Background()
	s, mock := newTestStore(t)

	content := []byte("verify-no-checksum-trailers")
	key := keyOf(content)
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if err := s.Put(ctx, key, content); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, err := s.Has(ctx, key); err != nil {
		t.Fatalf("Has: %v", err)
	}
	if _, err := s.Get(ctx, key); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if mock.SawChecksumOrChunked() {
		t.Fatal("blobs3 sent disallowed checksum/chunked headers")
	}

	// Prove s3mock actually rejects default SDK checksum headers when
	// WhenRequired is NOT set.
	rawCfg, err := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion("us-east-1"),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider("AKIA", "SECRET", "")),
	)
	if err != nil {
		t.Fatalf("LoadDefaultConfig: %v", err)
	}
	defaultClient := s3.NewFromConfig(rawCfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(mock.URL())
		o.UsePathStyle = true
	})
	_, err = defaultClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("protobay-blobs"),
		Key:    aws.String("should-reject"),
		Body:   bytes.NewReader(content),
	})
	if err == nil {
		t.Fatal("default S3 client PutObject unexpectedly succeeded; expected s3mock to reject checksum headers")
	}
	if !mock.SawChecksumOrChunked() {
		t.Fatal("s3mock did not detect checksum/chunked headers from default SDK client")
	}
}

func TestConcurrentPutGetHas(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)

	sameContent := bytes.Repeat([]byte("concurrent-same"), 512)
	sameKey := keyOf(sameContent)

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.Put(ctx, sameKey, sameContent); err != nil {
				errs <- err
			}
		}()
	}
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			content := []byte(fmt.Sprintf("concurrent-distinct-%d", i))
			key := keyOf(content)
			if err := s.Put(ctx, key, content); err != nil {
				errs <- fmt.Errorf("put %d: %w", i, err)
				return
			}
			has, err := s.Has(ctx, key)
			if err != nil || !has {
				errs <- fmt.Errorf("has %d: %v %w", i, has, err)
				return
			}
			got, err := s.Get(ctx, key)
			if err != nil || !bytes.Equal(got, content) {
				errs <- fmt.Errorf("get %d: equal=%v err=%w", i, bytes.Equal(got, content), err)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent op failed: %v", err)
	}
	got, err := s.Get(ctx, sameKey)
	if err != nil || !bytes.Equal(got, sameContent) {
		t.Fatalf("Get sameKey after concurrent Put: err=%v equal=%v", err, bytes.Equal(got, sameContent))
	}
}

func TestContextCanceled(t *testing.T) {
	s, _ := newTestStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	content := []byte("canceled")
	key := keyOf(content)
	if err := s.Put(ctx, key, content); !errors.Is(err, context.Canceled) {
		t.Fatalf("Put canceled err = %v, want context.Canceled", err)
	}
	if _, err := s.Get(ctx, key); !errors.Is(err, context.Canceled) {
		t.Fatalf("Get canceled err = %v, want context.Canceled", err)
	}
	if _, err := s.Has(ctx, key); !errors.Is(err, context.Canceled) {
		t.Fatalf("Has canceled err = %v, want context.Canceled", err)
	}
	if err := s.Ping(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Ping canceled err = %v, want context.Canceled", err)
	}
}

func mapKeys(m map[string][]byte) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// TestBlobStoreContract runs the shared storage.BlobStore suite (List/Delete).
func TestBlobStoreContract(t *testing.T) {
	storetest.RunBlob(t, func(t *testing.T) storage.BlobStore {
		s, _ := newTestStore(t)
		return s
	})
}

func TestListRespectsPrefix(t *testing.T) {
	ctx := context.Background()
	s, mock := newTestStore(t, func(o *Options) { o.Prefix = "org/protobay" })

	prefixed := []byte("prefixed-blob")
	if err := s.Put(ctx, keyOf(prefixed), prefixed); err != nil {
		t.Fatalf("Put: %v", err)
	}

	// A blob stored outside the configured prefix must not be listed.
	other, err := New(ctx, Options{
		Bucket:          "protobay-blobs",
		Region:          "us-east-1",
		Endpoint:        mock.URL(),
		UsePathStyle:    true,
		AccessKeyID:     "AKIAUNITTEST1234",
		SecretAccessKey: "super-secret-value-never-log",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	foreign := []byte("foreign-blob")
	if err := other.Put(ctx, keyOf(foreign), foreign); err != nil {
		t.Fatalf("Put foreign: %v", err)
	}

	infos, err := s.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(infos) != 1 || infos[0].Key != keyOf(prefixed) {
		t.Fatalf("List = %+v, want only %s", infos, keyOf(prefixed))
	}

	foreignInfos, err := other.List(ctx)
	if err != nil {
		t.Fatalf("List foreign: %v", err)
	}
	if len(foreignInfos) != 1 || foreignInfos[0].Key != keyOf(foreign) {
		t.Fatalf("foreign List = %+v, want only %s", foreignInfos, keyOf(foreign))
	}
}
