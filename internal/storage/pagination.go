package storage

import (
	"encoding/base64"
	"fmt"
	"strconv"
)

const (
	// DefaultPageSize is used when Page.Size is zero or negative.
	DefaultPageSize = 50
	// MaxPageSize caps Page.Size.
	MaxPageSize = 250
)

// PageBounds returns LIMIT and OFFSET for p. Size 0 => 50; sizes above 250 are capped.
// The token is base64url (unpadded) of the decimal offset.
func PageBounds(p Page) (limit, offset int, err error) {
	limit = p.Size
	if limit <= 0 {
		limit = DefaultPageSize
	}
	if limit > MaxPageSize {
		limit = MaxPageSize
	}
	if p.Token == "" {
		return limit, 0, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(p.Token)
	if err != nil {
		return 0, 0, fmt.Errorf("storage: invalid page token %q", p.Token)
	}
	offset, err = strconv.Atoi(string(raw))
	if err != nil || offset < 0 {
		return 0, 0, fmt.Errorf("storage: invalid page token %q", p.Token)
	}
	return limit, offset, nil
}

// NextPageToken returns the token for the page after offset when more rows exist.
// Callers query limit+1 rows; got is the number of rows returned.
func NextPageToken(limit, offset, got int) string {
	if got <= limit {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(offset + limit)))
}
