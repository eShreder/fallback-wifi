package keys

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

func generateEd25519AuthLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(ssh.MarshalAuthorizedKey(sshPub))
}

func generateRSAAuthLine(t *testing.T) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(ssh.MarshalAuthorizedKey(sshPub))
}

func writeTempFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "authorized_keys")
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadAuthorizedKeys_Ed25519(t *testing.T) {
	line := generateEd25519AuthLine(t)
	path := writeTempFile(t, line)

	keys, err := LoadAuthorizedKeys(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	if !keys[0].IsEd25519() {
		t.Error("expected Ed25519 key")
	}
	if keys[0].IsRSA() {
		t.Error("should not be RSA")
	}
}

func TestLoadAuthorizedKeys_RSA(t *testing.T) {
	line := generateRSAAuthLine(t)
	path := writeTempFile(t, line)

	keys, err := LoadAuthorizedKeys(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	if !keys[0].IsRSA() {
		t.Error("expected RSA key")
	}
	if keys[0].IsEd25519() {
		t.Error("should not be Ed25519")
	}
}

func TestLoadAuthorizedKeys_EmptyFile(t *testing.T) {
	path := writeTempFile(t, "")

	keys, err := LoadAuthorizedKeys(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keys) != 0 {
		t.Fatalf("expected 0 keys, got %d", len(keys))
	}
}

func TestLoadAuthorizedKeys_MissingFile(t *testing.T) {
	_, err := LoadAuthorizedKeys("/nonexistent/path/authorized_keys")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestLoadAuthorizedKeys_MalformedLine(t *testing.T) {
	content := "this is not a valid ssh key line\n" +
		"also garbage ==\n" +
		generateEd25519AuthLine(t)
	path := writeTempFile(t, content)

	keys, err := LoadAuthorizedKeys(path)
	if err != nil {
		t.Fatalf("unexpected error (should skip malformed, not panic): %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 valid key, got %d", len(keys))
	}
}

func TestLoadAuthorizedKeys_CommentsAndBlanks(t *testing.T) {
	content := "# this is a comment\n\n" +
		generateEd25519AuthLine(t) +
		"   # another comment\n" +
		generateRSAAuthLine(t)
	path := writeTempFile(t, content)

	keys, err := LoadAuthorizedKeys(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("expected 2 keys, got %d", len(keys))
	}
}
