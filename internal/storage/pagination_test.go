package storage

import (
	"encoding/base64"
	"testing"
)

func TestPageBounds(t *testing.T) {
	for _, tc := range []struct {
		name               string
		page               Page
		wantLimit, wantOff int
	}{
		{"zero size defaults", Page{}, DefaultPageSize, 0},
		{"negative size defaults", Page{Size: -1}, DefaultPageSize, 0},
		{"explicit size", Page{Size: 7}, 7, 0},
		{"capped size", Page{Size: 1000}, MaxPageSize, 0},
		{"token offset", Page{Size: 10, Token: base64.RawURLEncoding.EncodeToString([]byte("30"))}, 10, 30},
	} {
		limit, offset, err := PageBounds(tc.page)
		if err != nil || limit != tc.wantLimit || offset != tc.wantOff {
			t.Errorf("%s: PageBounds = %d, %d, %v; want %d, %d", tc.name, limit, offset, err, tc.wantLimit, tc.wantOff)
		}
	}
	for _, token := range []string{"!!", base64.RawURLEncoding.EncodeToString([]byte("x")),
		base64.RawURLEncoding.EncodeToString([]byte("-1"))} {
		if _, _, err := PageBounds(Page{Token: token}); err == nil {
			t.Errorf("PageBounds accepted invalid token %q", token)
		}
	}
}

func TestNextPageToken(t *testing.T) {
	if got := NextPageToken(10, 0, 10); got != "" {
		t.Errorf("NextPageToken on last page = %q, want empty", got)
	}
	tok := NextPageToken(10, 20, 11)
	if tok == "" {
		t.Fatal("NextPageToken with more rows = empty")
	}
	limit, offset, err := PageBounds(Page{Size: 10, Token: tok})
	if err != nil || limit != 10 || offset != 30 {
		t.Fatalf("round trip = %d, %d, %v; want 10, 30", limit, offset, err)
	}
}
