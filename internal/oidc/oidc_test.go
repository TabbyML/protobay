package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/TabbyML/protobay/internal/config"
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

func makeTestJWT(t *testing.T, payload map[string]any) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return hdr + "." + base64.RawURLEncoding.EncodeToString(body) + ".signature"
}

func TestParseIDTokenClaims(t *testing.T) {
	if got := ParseIDTokenClaims(""); got != nil {
		t.Errorf("empty token = %v, want nil", got)
	}
	if got := ParseIDTokenClaims("not-a-jwt"); got != nil {
		t.Errorf("malformed token = %v, want nil", got)
	}
	if got := ParseIDTokenClaims("a.!!!.c"); got != nil {
		t.Errorf("bad base64 = %v, want nil", got)
	}
	jwt := makeTestJWT(t, map[string]any{"sub": "u1", "groups": []string{"eng-all", "admins"}})
	claims := ParseIDTokenClaims(jwt)
	if claims == nil || claims["sub"] != "u1" {
		t.Fatalf("ParseIDTokenClaims = %#v", claims)
	}
}

func TestFetchUserInfoGroupsExtraction(t *testing.T) {
	var userinfoPayload map[string]any
	idTok := makeTestJWT(t, map[string]any{
		"sub":    "u1",
		"groups": []string{"id-group", "shared"},
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok-1",
				"id_token":     idTok,
			})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(userinfoPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Merges groups from both userinfo and id_token (deduplicated).
	c := New(config.OIDCConfig{
		Issuer:        srv.URL,
		ClientID:      "cid",
		ClientSecret:  "csec",
		UsernameClaim: "preferred_username",
		GroupsClaim:   "groups",
	}, "https://reg.example.com/cb", nil)

	tokens, err := c.ExchangeCodeForTokens(context.Background(), srv.URL+"/token", "code-1", "")
	if err != nil {
		t.Fatalf("ExchangeCodeForTokens: %v", err)
	}
	if tokens.AccessToken != "tok-1" || tokens.IDToken != idTok {
		t.Fatalf("tokens = %+v", tokens)
	}

	userinfoPayload = map[string]any{
		"preferred_username": "alice",
		"groups":             []any{"ui-group", "shared"},
	}
	info, err := c.FetchUserInfo(context.Background(), srv.URL+"/userinfo", tokens.AccessToken, tokens.IDToken)
	if err != nil {
		t.Fatalf("FetchUserInfo: %v", err)
	}
	if info.Username != "alice" {
		t.Errorf("username = %q, want alice", info.Username)
	}
	want := []string{"ui-group", "shared", "id-group"}
	if !reflect.DeepEqual(info.Groups, want) {
		t.Errorf("groups = %v, want %v", info.Groups, want)
	}

	// Missing claim in userinfo still extracts from id_token cleanly.
	userinfoPayload = map[string]any{"preferred_username": "alice"}
	info, err = c.FetchUserInfo(context.Background(), srv.URL+"/userinfo", tokens.AccessToken, tokens.IDToken)
	if err != nil {
		t.Fatalf("FetchUserInfo (id_token only): %v", err)
	}
	if !reflect.DeepEqual(info.Groups, []string{"id-group", "shared"}) {
		t.Errorf("id_token-only groups = %v", info.Groups)
	}

	// Missing claim in both returns nil without error.
	info, err = c.FetchUserInfo(context.Background(), srv.URL+"/userinfo", tokens.AccessToken, "")
	if err != nil {
		t.Fatalf("FetchUserInfo (no groups): %v", err)
	}
	if len(info.Groups) != 0 {
		t.Errorf("expected empty groups, got %v", info.Groups)
	}

	// GroupsClaim empty disables extraction even when claims are present.
	disabled := New(config.OIDCConfig{
		Issuer:        srv.URL,
		ClientID:      "cid",
		ClientSecret:  "csec",
		UsernameClaim: "preferred_username",
		GroupsClaim:   "",
	}, "https://reg.example.com/cb", nil)
	userinfoPayload = map[string]any{
		"preferred_username": "alice",
		"groups":             []any{"should-be-ignored"},
	}
	info, err = disabled.FetchUserInfo(context.Background(), srv.URL+"/userinfo", tokens.AccessToken, tokens.IDToken)
	if err != nil {
		t.Fatalf("FetchUserInfo (disabled): %v", err)
	}
	if len(info.Groups) != 0 || disabled.GroupSyncEnabled() {
		t.Errorf("disabled client returned groups=%v enabled=%v", info.Groups, disabled.GroupSyncEnabled())
	}
}
