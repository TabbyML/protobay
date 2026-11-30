package auth_test

import (
	"context"
	"testing"

	"github.com/icycodes/protobuf-registry/internal/auth"
)

func TestPrincipalContext(t *testing.T) {
	if (auth.Principal{}).Authenticated() {
		t.Fatal("zero Principal reported Authenticated() == true")
	}

	if p := auth.FromContext(context.Background()); p.Authenticated() {
		t.Fatalf("expected anonymous principal from empty context, got %+v", p)
	}
	if p := auth.FromContext(nil); p.Authenticated() {
		t.Fatalf("expected anonymous principal from nil context, got %+v", p)
	}

	want := auth.Principal{UserID: "01900000000070008000000000000001", Username: "alice", Admin: true}
	ctx := auth.WithPrincipal(context.Background(), want)
	got := auth.FromContext(ctx)
	if got != want {
		t.Fatalf("FromContext = %+v, want %+v", got, want)
	}
	if !got.Authenticated() {
		t.Fatal("expected populated Principal to report Authenticated() == true")
	}
}
