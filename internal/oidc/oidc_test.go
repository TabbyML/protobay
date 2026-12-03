package oidc

import (
	"strings"
	"testing"
)

func TestValidateUsername(t *testing.T) {
	for _, ok := range []string{"alice", "a1", "team-42", strings.Repeat("a", 48)} {
		if err := ValidateUsername(ok); err != nil {
			t.Errorf("ValidateUsername(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"", "a", "A", "api", "login", "Bad User", "-lead", "../evil", strings.Repeat("a", 49)} {
		if err := ValidateUsername(bad); err == nil {
			t.Errorf("ValidateUsername(%q) = nil, want error", bad)
		}
	}
}

func TestPublicBaseURL(t *testing.T) {
	for in, want := range map[string]string{
		"":                    "https://localhost:8080",
		"bsr.example.com":     "https://bsr.example.com",
		"bsr.example.com/":    "https://bsr.example.com",
		"http://127.0.0.1:9":  "http://127.0.0.1:9",
		"https://reg.example": "https://reg.example",
	} {
		if got := PublicBaseURL(in); got != want {
			t.Errorf("PublicBaseURL(%q) = %q, want %q", in, got, want)
		}
	}
}
