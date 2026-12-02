// Package blobs3 implements storage.BlobStore backed by an S3-compatible
// object store (AWS S3, Cloudflare R2, MinIO, Garage, etc.).
// Objects live at <prefix>shake256/<key[0:2]>/<key>.
package blobs3

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/icycodes/protobay/internal/storage"
)

// shake256Size is the SHAKE256 output length in bytes; keys are its lowercase hex.
const shake256Size = 64

var _ storage.BlobStore = (*Store)(nil)

// Options configures an S3-compatible BlobStore.
type Options struct {
	Bucket          string
	Region          string
	Endpoint        string
	Prefix          string
	UsePathStyle    bool
	AccessKeyID     string // both AccessKeyID and SecretAccessKey empty => default AWS credential chain
	SecretAccessKey string
}

// Store is an S3-compatible content-addressed blob store.
type Store struct {
	client *s3.Client
	bucket string
	prefix string
}

// New constructs a Store backed by the configured S3-compatible bucket.
func New(ctx context.Context, opts Options) (*Store, error) {
	if opts.Bucket == "" {
		return nil, errors.New("blobs3: bucket must not be empty")
	}
	if (opts.AccessKeyID != "") != (opts.SecretAccessKey != "") {
		return nil, errors.New("blobs3: access_key_id and secret_access_key must be set together")
	}

	region := opts.Region
	if region == "" {
		region = "us-east-1"
	}

	loadOpts := []func(*awsconfig.LoadOptions) error{
		awsconfig.WithRegion(region),
	}
	if opts.AccessKeyID != "" {
		loadOpts = append(loadOpts, awsconfig.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(opts.AccessKeyID, opts.SecretAccessKey, ""),
		))
	}

	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, loadOpts...)
	if err != nil {
		return nil, fmt.Errorf("blobs3: load aws config: %w", err)
	}

	client := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		if opts.Endpoint != "" {
			o.BaseEndpoint = aws.String(opts.Endpoint)
		}
		o.UsePathStyle = opts.UsePathStyle
		// Pin checksum settings to WhenRequired so S3-compatible stores
		// (R2, MinIO, Garage, mocks) do not reject aws-chunked CRC trailers.
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})

	return &Store{
		client: client,
		bucket: opts.Bucket,
		prefix: normalizePrefix(opts.Prefix),
	}, nil
}

func normalizePrefix(p string) string {
	p = strings.Trim(p, "/")
	if p == "" {
		return ""
	}
	return p + "/"
}

// validKey reports whether key is lowercase hex of a 64-byte digest.
func validKey(key string) bool {
	if len(key) != 2*shake256Size {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (s *Store) objectKey(key string) string {
	return s.prefix + "shake256/" + key[:2] + "/" + key
}

// Put stores content under key after verifying key == hex(shake256(content)).
// Put is idempotent because keys uniquely identify content.
func (s *Store) Put(ctx context.Context, key string, content []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validKey(key) || hex.EncodeToString(sha3.SumSHAKE256(content, shake256Size)) != key {
		return storage.ErrDigestMismatch
	}
	_, err := s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(s.bucket),
		Key:           aws.String(s.objectKey(key)),
		Body:          bytes.NewReader(content),
		ContentLength: aws.Int64(int64(len(content))),
		ContentType:   aws.String("application/octet-stream"),
	})
	if err != nil {
		return fmt.Errorf("blobs3: put %s: %w", key, err)
	}
	return nil
}

// Get returns the content stored under key, or storage.ErrNotFound.
func (s *Store) Get(ctx context.Context, key string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !validKey(key) {
		return nil, storage.ErrNotFound
	}
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s.objectKey(key)),
	})
	if err != nil {
		if isObjectNotFound(err) {
			return nil, storage.ErrNotFound
		}
		return nil, fmt.Errorf("blobs3: get %s: %w", key, err)
	}
	defer out.Body.Close()

	data, err := io.ReadAll(out.Body)
	if err != nil {
		return nil, fmt.Errorf("blobs3: read %s: %w", key, err)
	}
	return data, nil
}

// List returns every blob under the configured prefix. It paginates
// ListObjectsV2 internally, so a large bucket is walked without loading all
// object keys at once.
func (s *Store) List(ctx context.Context) ([]storage.BlobInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var out []storage.BlobInfo
	var token *string
	for {
		page, err := s.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket:            aws.String(s.bucket),
			Prefix:            aws.String(s.prefix + "shake256/"),
			ContinuationToken: token,
		})
		if err != nil {
			return nil, fmt.Errorf("blobs3: list: %w", err)
		}
		for _, obj := range page.Contents {
			key, ok := s.keyFromObjectKey(aws.ToString(obj.Key))
			if !ok {
				continue
			}
			info := storage.BlobInfo{Key: key}
			if obj.Size != nil {
				info.Size = *obj.Size
			}
			if obj.LastModified != nil {
				info.ModTime = obj.LastModified.UTC()
			}
			out = append(out, info)
		}
		if !aws.ToBool(page.IsTruncated) || page.NextContinuationToken == nil {
			break
		}
		token = page.NextContinuationToken
	}
	return out, nil
}

// keyFromObjectKey extracts the blob key from a full object key, reporting
// false for keys outside the content-addressed layout.
func (s *Store) keyFromObjectKey(objectKey string) (string, bool) {
	rest, ok := strings.CutPrefix(objectKey, s.prefix+"shake256/")
	if !ok {
		return "", false
	}
	_, key, ok := strings.Cut(rest, "/")
	if !ok || !validKey(key) {
		return "", false
	}
	return key, true
}

// Delete removes the object under key. S3 DeleteObject is idempotent, so
// deleting a missing key succeeds; invalid keys are ignored.
func (s *Store) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validKey(key) {
		return nil
	}
	if _, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s.objectKey(key)),
	}); err != nil {
		return fmt.Errorf("blobs3: delete %s: %w", key, err)
	}
	return nil
}

// Has reports whether an object exists under key.
func (s *Store) Has(ctx context.Context, key string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !validKey(key) {
		return false, nil
	}
	_, err := s.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s.objectKey(key)),
	})
	if err != nil {
		if isObjectNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("blobs3: has %s: %w", key, err)
	}
	return true, nil
}

// Ping verifies the configured bucket exists and is reachable.
func (s *Store) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := s.client.HeadBucket(ctx, &s3.HeadBucketInput{
		Bucket: aws.String(s.bucket),
	})
	if err != nil {
		return fmt.Errorf("blobs3: ping bucket %s: %w", s.bucket, err)
	}
	return nil
}

func isObjectNotFound(err error) bool {
	var noSuchKey *s3types.NoSuchKey
	if errors.As(err, &noSuchKey) {
		return true
	}
	var notFound *s3types.NotFound
	if errors.As(err, &notFound) {
		return true
	}
	var noSuchBucket *s3types.NoSuchBucket
	if errors.As(err, &noSuchBucket) {
		return false
	}
	var apiErr interface{ ErrorCode() string }
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "NoSuchKey", "NotFound":
			return true
		case "NoSuchBucket":
			return false
		}
	}
	var respErr *awshttp.ResponseError
	if errors.As(err, &respErr) && respErr.HTTPStatusCode() == http.StatusNotFound {
		return true
	}
	return false
}
