package deviceflow

import (
	"bytes"
	"strings"
	"testing"
)

func TestGenerateDeviceCode(t *testing.T) {
	c1, h1, err := GenerateDeviceCode()
	if err != nil {
		t.Fatalf("GenerateDeviceCode: %v", err)
	}
	c2, h2, err := GenerateDeviceCode()
	if err != nil {
		t.Fatalf("GenerateDeviceCode second: %v", err)
	}
	if c1 == c2 {
		t.Fatal("GenerateDeviceCode returned duplicate code")
	}
	if len(h1) != 32 || len(h2) != 32 {
		t.Fatalf("hash lens = %d, %d; want 32", len(h1), len(h2))
	}
	if !bytes.Equal(h1, HashDeviceCode(c1)) {
		t.Fatal("HashDeviceCode mismatch")
	}
}

func TestUserCodes(t *testing.T) {
	seen := make(map[string]bool)
	for range 100 {
		code, err := GenerateUserCode()
		if err != nil {
			t.Fatalf("GenerateUserCode: %v", err)
		}
		if len(code) != 8 {
			t.Fatalf("len(%q) = %d, want 8", code, len(code))
		}
		if !IsValidUserCode(code) {
			t.Fatalf("generated code %q failed IsValidUserCode", code)
		}
		for i := range len(code) {
			if strings.IndexByte(userCodeAlphabet, code[i]) < 0 {
				t.Fatalf("code %q contains character outside alphabet", code)
			}
		}
		formatted := FormatUserCode(code)
		if len(formatted) != 9 || formatted[4] != '-' {
			t.Fatalf("FormatUserCode(%q) = %q, want XXXX-XXXX", code, formatted)
		}
		if got := NormalizeUserCode(strings.ToLower(formatted)); got != code {
			t.Fatalf("NormalizeUserCode(%q) = %q, want %q", strings.ToLower(formatted), got, code)
		}
		seen[code] = true
	}
	if len(seen) < 95 {
		t.Fatalf("unexpectedly low uniqueness across 100 generated user codes: %d", len(seen))
	}

	if got := NormalizeUserCode("  bcdf - ghjk \t\n"); got != "BCDFGHJK" {
		t.Fatalf("NormalizeUserCode whitespace/dash = %q, want BCDFGHJK", got)
	}
	if IsValidUserCode("AEIOUBCD") {
		t.Fatal("IsValidUserCode accepted vowels")
	}
	if IsValidUserCode("BCDF") {
		t.Fatal("IsValidUserCode accepted short code")
	}
}
