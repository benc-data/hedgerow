package crypto

import (
	"bytes"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

func testRing(t testing.TB) *Keyring {
	t.Helper()
	root := bytes.Repeat([]byte{7}, 32)
	k, err := NewKeyring(root)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func fk(t testing.TB, k *Keyring, ns, field, norm string) *FieldKeys {
	t.Helper()
	f, err := k.For(ns, field, norm)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestRootKeyLength(t *testing.T) {
	if _, err := NewKeyring(make([]byte, 16)); err == nil {
		t.Fatal("expected error for short root key")
	}
}

func TestRoundTrip(t *testing.T) {
	f := fk(t, testRing(t), "public.users", "email", "lower_trim")
	for _, pt := range []string{"", "jane@example.com", "üñíçødé ✓", strings.Repeat("x", 10000)} {
		env, err := f.Encrypt(pt)
		if err != nil {
			t.Fatal(err)
		}
		if !IsEnvelope(env) {
			t.Fatalf("missing prefix: %s", env)
		}
		if pt != "" && strings.Contains(env, pt) {
			t.Fatal("plaintext visible in envelope")
		}
		got, canary, err := f.Decrypt(env)
		if err != nil || canary || got != pt {
			t.Fatalf("Decrypt = %q,%v,%v", got, canary, err)
		}
	}
}

func TestNoncesDiffer(t *testing.T) {
	f := fk(t, testRing(t), "public.users", "email", "none")
	a, _ := f.Encrypt("same")
	b, _ := f.Encrypt("same")
	if a == b {
		t.Fatal("two encryptions of the same value are identical")
	}
}

func TestTamperingDetected(t *testing.T) {
	f := fk(t, testRing(t), "public.users", "email", "none")
	env, _ := f.Encrypt("secret")
	e, err := ParseEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	for i := range e.Ciphertext {
		mod := Envelope{Gen: e.Gen, Nonce: e.Nonce, Ciphertext: append([]byte(nil), e.Ciphertext...)}
		mod.Ciphertext[i] ^= 0x01
		if _, _, err := f.Decrypt(mod.String()); !errors.Is(err, ErrTampered) {
			t.Fatalf("byte %d flip: err = %v", i, err)
		}
	}
	mod := Envelope{Gen: e.Gen, Nonce: append([]byte(nil), e.Nonce...), Ciphertext: e.Ciphertext}
	mod.Nonce[0] ^= 1
	if _, _, err := f.Decrypt(mod.String()); !errors.Is(err, ErrTampered) {
		t.Fatalf("nonce flip: err = %v", err)
	}
	mod = Envelope{Gen: 9, Nonce: e.Nonce, Ciphertext: e.Ciphertext}
	if _, _, err := f.Decrypt(mod.String()); !errors.Is(err, ErrUnknownGen) {
		t.Fatalf("gen change: err = %v", err)
	}
}

func TestErrorsCarryNoValues(t *testing.T) {
	f := fk(t, testRing(t), "public.users", "email", "none")
	env, _ := f.Encrypt("LEAKCHECK-7f3a")
	other := fk(t, testRing(t), "public.users", "ssn", "none")
	_, _, err := other.Decrypt(env)
	if err == nil || strings.Contains(err.Error(), "LEAKCHECK") || strings.Contains(err.Error(), env) {
		t.Fatalf("bad error: %v", err)
	}
}

func TestAADMismatch(t *testing.T) {
	k := testRing(t)
	email := fk(t, k, "public.users", "email", "none")
	env, _ := email.Encrypt("secret")
	for _, other := range []*FieldKeys{
		fk(t, k, "public.users", "ssn", "none"),
		fk(t, k, "public.admins", "email", "none"),
		fk(t, k, "app.customers", "email", "none"),
	} {
		if _, _, err := other.Decrypt(env); !errors.Is(err, ErrTampered) {
			t.Errorf("%s.%s decrypted a value from another field: %v", other.Namespace, other.Field, err)
		}
	}
}

func TestDifferentRootKeys(t *testing.T) {
	a := fk(t, testRing(t), "public.users", "email", "none")
	root := make([]byte, 32)
	_, _ = rand.Read(root)
	k2, _ := NewKeyring(root)
	b := fk(t, k2, "public.users", "email", "none")
	env, _ := a.Encrypt("x")
	if _, _, err := b.Decrypt(env); !errors.Is(err, ErrTampered) {
		t.Fatal("other root key decrypted")
	}
	if a.BlindIndex("x") == b.BlindIndex("x") {
		t.Fatal("blind index identical across root keys")
	}
}

func TestCanaryDetection(t *testing.T) {
	f := fk(t, testRing(t), "public.users", "email", "lower_trim")
	env, err := f.EncryptCanary("decoy@canary.example.org")
	if err != nil {
		t.Fatal(err)
	}
	pt, canary, err := f.Decrypt(env)
	if err != nil || !canary || pt != "decoy@canary.example.org" {
		t.Fatalf("canary Decrypt = %q,%v,%v", pt, canary, err)
	}
	real, _ := f.Encrypt("x")
	if len(real) != len(mustEnc(t, f.EncryptCanary, "x")) {
		t.Fatal("canary envelope length differs from real envelope")
	}
}

func mustEnc(t *testing.T, fn func(string) (string, error), s string) string {
	t.Helper()
	out, err := fn(s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestBlindIndex(t *testing.T) {
	k := testRing(t)
	f := fk(t, k, "public.users", "email", "lower_trim")
	a := f.BlindIndex("A@B.com")
	if a != f.BlindIndex("  a@b.com  ") {
		t.Fatal("normalization did not equalize")
	}
	if a != fk(t, testRing(t), "public.users", "email", "lower_trim").BlindIndex("a@b.com") {
		t.Fatal("blind index not deterministic across keyrings with same root")
	}
	if len(a) != 32 || strings.ToLower(a) != a {
		t.Fatalf("blind index format: %q", a)
	}
	if a == f.BlindIndex("a@c.com") {
		t.Fatal("collision")
	}
	if a == fk(t, k, "public.users", "backup_email", "lower_trim").BlindIndex("a@b.com") {
		t.Fatal("blind index identical across fields")
	}
	if !BlindIndexEqual(a, f.BlindIndex("a@b.com")) || BlindIndexEqual(a, f.BlindIndex("z")) {
		t.Fatal("BlindIndexEqual")
	}
	ssn := fk(t, k, "public.users", "ssn", "digits_only")
	if ssn.BlindIndex("123-45-6789") != ssn.BlindIndex("123 45 6789") {
		t.Fatal("digits_only normalization")
	}
	none := fk(t, k, "public.users", "name", "none")
	if none.BlindIndex("Jane") == none.BlindIndex("jane") {
		t.Fatal("none normalization should be case-sensitive")
	}
}

func TestNormalize(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"none", " A ", " A "},
		{"lower_trim", "  Jane.DOE@Example.COM \t", "jane.doe@example.com"},
		{"digits_only", "(555) 010-0123", "5550100123"},
		{"digits_only", "abc", ""},
	}
	for _, c := range cases {
		if got := Normalize(c.name, c.in); got != c.want {
			t.Errorf("Normalize(%s,%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

func TestMasks(t *testing.T) {
	cases := []struct{ mask, in, want string }{
		{"email", "jane.doe@example.com", "j***@example.com"},
		{"email", "@example.com", "***@example.com"},
		{"email", "not-an-email", Redacted},
		{"last4", "123-45-6789", "***-**-6789"},
		{"last4", "4111 1111 1111 1234", "**** **** **** 1234"},
		{"last4", "1234", "****"},
		{"last4", "", ""},
		{"initials", "Jane Doe", "J. D."},
		{"initials", "jane  q   public", "J. Q. P."},
		{"initials", "  ", Redacted},
		{"redact", "anything", Redacted},
		{"unknown", "anything", Redacted},
	}
	for _, c := range cases {
		if got := Mask(c.mask, c.in); got != c.want {
			t.Errorf("Mask(%s,%q) = %q, want %q", c.mask, c.in, got, c.want)
		}
	}
}

func TestParseEnvelopeErrors(t *testing.T) {
	for _, s := range []string{"", "plain", "enc:v1:", "enc:v1:!!!", "enc:v1:AAAA"} {
		if _, err := ParseEnvelope(s); err == nil {
			t.Errorf("ParseEnvelope(%q) succeeded", s)
		}
	}
}

func FuzzParseEnvelope(f *testing.F) {
	k := testRing(f)
	fkeys := fk(f, k, "public.users", "email", "none")
	good, _ := fkeys.Encrypt("hello")
	f.Add(good)
	f.Add("enc:v1:")
	f.Add("enc:v1:AQ")
	f.Add("plain")
	f.Fuzz(func(t *testing.T, s string) {
		env, err := ParseEnvelope(s)
		if err == nil {
			if env.String() != s && !strings.HasSuffix(s, "=") {
				// Re-encoding must be stable for canonical input.
				if _, err2 := ParseEnvelope(env.String()); err2 != nil {
					t.Fatalf("re-encoded envelope does not parse")
				}
			}
		}
		pt, _, err := fkeys.Decrypt(s)
		if err == nil && s != good && !IsEnvelope(s) {
			t.Fatalf("decrypted a non-envelope")
		}
		_ = pt
	})
}
