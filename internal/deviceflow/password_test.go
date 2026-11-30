package deviceflow

import (
	"strings"
	"testing"
)

func TestHashAndVerifyPassword(t *testing.T) {
	pw := "correct-horse-battery-staple"
	hash, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	parts := strings.Split(hash, "$")
	if len(parts) != 4 {
		t.Fatalf("expected 4 $-separated parts, got %d (%q)", len(parts), hash)
	}
	if parts[0] != "pbkdf2-sha256" || parts[1] != "600000" {
		t.Fatalf("unexpected header %q$%q", parts[0], parts[1])
	}
	if !VerifyPassword(hash, pw) {
		t.Fatal("VerifyPassword returned false for matching password")
	}
	if VerifyPassword(hash, "wrong-password-123") {
		t.Fatal("VerifyPassword returned true for wrong password")
	}

	// Second hash of the same password must use a different random salt.
	hash2, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword second call: %v", err)
	}
	if hash == hash2 {
		t.Fatal("HashPassword produced identical output twice; expected unique random salts")
	}
}

func TestHashPasswordMinimumLength(t *testing.T) {
	if _, err := HashPassword("1234567"); err != ErrPasswordTooShort {
		t.Fatalf("7-char password err = %v, want ErrPasswordTooShort", err)
	}
	if _, err := HashPassword(""); err != ErrPasswordTooShort {
		t.Fatalf("empty password err = %v, want ErrPasswordTooShort", err)
	}
	h, err := hashPasswordWithIterations("12345678", 1000)
	if err != nil {
		t.Fatalf("8-char password rejected: %v", err)
	}
	if !VerifyPassword(h, "12345678") {
		t.Fatal("VerifyPassword failed for 8-char password")
	}
}

func TestVerifyPasswordTamperAndMalformed(t *testing.T) {
	h, err := hashPasswordWithIterations("valid-password-123", 1000)
	if err != nil {
		t.Fatalf("hashPasswordWithIterations: %v", err)
	}
	parts := strings.Split(h, "$")

	// Tamper with the derived key.
	tamperedKey := parts[3]
	if tamperedKey[0] == 'A' {
		tamperedKey = "B" + tamperedKey[1:]
	} else {
		tamperedKey = "A" + tamperedKey[1:]
	}
	tamperedHash := strings.Join([]string{parts[0], parts[1], parts[2], tamperedKey}, "$")
	if VerifyPassword(tamperedHash, "valid-password-123") {
		t.Fatal("VerifyPassword accepted tampered hash")
	}

	// Tamper with the salt.
	tamperedSalt := parts[2]
	if tamperedSalt[0] == 'A' {
		tamperedSalt = "B" + tamperedSalt[1:]
	} else {
		tamperedSalt = "A" + tamperedSalt[1:]
	}
	if VerifyPassword(strings.Join([]string{parts[0], parts[1], tamperedSalt, parts[3]}, "$"), "valid-password-123") {
		t.Fatal("VerifyPassword accepted tampered salt")
	}

	malformed := []string{
		"",
		"not-a-hash",
		"bcrypt$10$abc$def",
		"pbkdf2-sha256$0$" + parts[2] + "$" + parts[3],
		"pbkdf2-sha256$-1$" + parts[2] + "$" + parts[3],
		"pbkdf2-sha256$99999999$" + parts[2] + "$" + parts[3],
		"pbkdf2-sha256$1000$!!!$" + parts[3],
		"pbkdf2-sha256$1000$" + parts[2] + "$!!!",
		"pbkdf2-sha256$1000$$" + parts[3],
		"pbkdf2-sha256$1000$" + parts[2] + "$",
		h + "$extra",
	}
	for _, m := range malformed {
		if VerifyPassword(m, "valid-password-123") {
			t.Errorf("VerifyPassword accepted malformed hash %q", m)
		}
	}
	if VerifyPassword(h, "") {
		t.Error("VerifyPassword accepted empty password")
	}
}
