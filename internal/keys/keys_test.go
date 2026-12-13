package keys

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
)

func TestLocalGenerateAndRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "root.key")
	if err := GenerateLocal(path); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", st.Mode().Perm())
	}
	key, err := (&LocalFile{Path: path}).RootKey(context.Background())
	if err != nil || len(key) != 32 {
		t.Fatalf("RootKey = %d bytes, %v", len(key), err)
	}
	if err := GenerateLocal(path); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("overwrite: %v", err)
	}
}

func TestLocalRejectsLoosePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.key")
	if err := GenerateLocal(path); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604} {
		_ = os.Chmod(path, mode)
		if _, err := (&LocalFile{Path: path}).RootKey(context.Background()); err == nil || !strings.Contains(err.Error(), "0600") {
			t.Errorf("mode %o: err = %v", mode, err)
		}
	}
	_ = os.Chmod(path, 0o400)
	if _, err := (&LocalFile{Path: path}).RootKey(context.Background()); err != nil {
		t.Errorf("0400 should be accepted: %v", err)
	}
}

func TestLocalRejectsBadContent(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{"notb64": "!!!", "short": "AAAA"} {
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, []byte(content), 0o600)
		_, err := (&LocalFile{Path: p}).RootKey(context.Background())
		if err == nil {
			t.Errorf("%s: expected error", name)
		}
		if err != nil && strings.Contains(err.Error(), content) {
			t.Errorf("%s: error echoes file content", name)
		}
	}
	if _, err := (&LocalFile{Path: filepath.Join(dir, "missing")}).RootKey(context.Background()); err == nil {
		t.Error("missing file: expected error")
	}
}

// fakeKMS wraps keys with AES-GCM under a fixed key, like KMS would.
type fakeKMS struct{ aead cipher.AEAD }

func newFakeKMS() *fakeKMS {
	b, _ := aes.NewCipher(bytes.Repeat([]byte{3}, 32))
	g, _ := cipher.NewGCM(b)
	return &fakeKMS{aead: g}
}

func (f *fakeKMS) GenerateDataKey(_ context.Context, in *kms.GenerateDataKeyInput, _ ...func(*kms.Options)) (*kms.GenerateDataKeyOutput, error) {
	if *in.KeyId != "alias/fieldveil-root" {
		return nil, errors.New("NotFoundException")
	}
	pt := make([]byte, 32)
	_, _ = rand.Read(pt)
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	blob := append(nonce, f.aead.Seal(nil, nonce, pt, nil)...)
	return &kms.GenerateDataKeyOutput{Plaintext: pt, CiphertextBlob: blob}, nil
}

func (f *fakeKMS) Decrypt(_ context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	b := in.CiphertextBlob
	if len(b) < 12 {
		return nil, errors.New("InvalidCiphertextException")
	}
	pt, err := f.aead.Open(nil, b[:12], b[12:], nil)
	if err != nil {
		return nil, errors.New("InvalidCiphertextException")
	}
	return &kms.DecryptOutput{Plaintext: pt}, nil
}

func TestKMSGenerateAndUnwrap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.key.wrapped")
	f := newFakeKMS()
	if err := GenerateKMS(context.Background(), f, "alias/fieldveil-root", path); err != nil {
		t.Fatal(err)
	}
	p := &AWSKMS{Client: f, KeyID: "alias/fieldveil-root", WrappedFile: path}
	k1, err := p.RootKey(context.Background())
	if err != nil || len(k1) != 32 {
		t.Fatalf("RootKey: %v", err)
	}
	k2, _ := p.RootKey(context.Background())
	if !bytes.Equal(k1, k2) {
		t.Fatal("unwrap not stable")
	}
	if err := GenerateKMS(context.Background(), f, "alias/other", filepath.Join(t.TempDir(), "x")); err == nil {
		t.Fatal("expected error for unknown key")
	}
}
