// Package crypto implements field encryption, key derivation, blind indexes
// and masks. It uses only the Go standard library and golang.org/x/crypto.
//
// Envelope: "enc:v1:" + base64url(gen | nonce(12) | ciphertext+tag), sealed
// with AES-256-GCM under a per-field key derived from the root key with
// HKDF-SHA256. The AAD is "<namespace>.<field>".
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"golang.org/x/crypto/hkdf"
)

// Prefix marks an encrypted value. It is deliberately name-neutral.
const Prefix = "enc:v1:"

// CurrentGen is the key generation used for new encryptions.
const CurrentGen byte = 1

const (
	rootKeyLen = 32
	nonceLen   = 12
	bidxLen    = 16
)

// Errors. None of them carry values.
var (
	ErrNotEnvelope = errors.New("value is not an encrypted envelope")
	ErrMalformed   = errors.New("malformed encrypted envelope")
	ErrUnknownGen  = errors.New("encrypted envelope uses an unknown key generation")
	ErrTampered    = errors.New("encrypted value failed authentication with every key (tampered or moved)")
)

// IsEnvelope reports whether s carries the envelope prefix.
func IsEnvelope(s string) bool { return strings.HasPrefix(s, Prefix) }

// Envelope is a parsed envelope.
type Envelope struct {
	Gen        byte
	Nonce      []byte
	Ciphertext []byte // includes the GCM tag
}

// ParseEnvelope decodes an envelope string without decrypting it.
func ParseEnvelope(s string) (Envelope, error) {
	if !IsEnvelope(s) {
		return Envelope{}, ErrNotEnvelope
	}
	raw, err := base64.RawURLEncoding.DecodeString(s[len(Prefix):])
	if err != nil {
		return Envelope{}, ErrMalformed
	}
	if len(raw) < 1+nonceLen+16 {
		return Envelope{}, ErrMalformed
	}
	return Envelope{Gen: raw[0], Nonce: raw[1 : 1+nonceLen], Ciphertext: raw[1+nonceLen:]}, nil
}

func (e Envelope) String() string {
	buf := make([]byte, 0, 1+len(e.Nonce)+len(e.Ciphertext))
	buf = append(buf, e.Gen)
	buf = append(buf, e.Nonce...)
	buf = append(buf, e.Ciphertext...)
	return Prefix + base64.RawURLEncoding.EncodeToString(buf)
}

// Keyring derives and caches per-field keys from one root key.
type Keyring struct {
	root  []byte
	mu    sync.Mutex
	cache map[string]*FieldKeys
}

// NewKeyring copies root, which must be 32 bytes.
func NewKeyring(root []byte) (*Keyring, error) {
	if len(root) != rootKeyLen {
		return nil, fmt.Errorf("root key must be %d bytes, got %d", rootKeyLen, len(root))
	}
	r := make([]byte, rootKeyLen)
	copy(r, root)
	return &Keyring{root: r, cache: map[string]*FieldKeys{}}, nil
}

// FieldKeys holds the derived keys for one field.
type FieldKeys struct {
	Namespace string
	Field     string
	Normalize string

	aad    []byte
	enc    map[byte]cipher.AEAD
	canary map[byte]cipher.AEAD
	bidx   []byte
}

// For returns keys for namespace.field. normalize names the blind-index
// normalizer (none, lower_trim, digits_only).
func (k *Keyring) For(namespace, field, normalize string) (*FieldKeys, error) {
	id := namespace + "." + field
	k.mu.Lock()
	defer k.mu.Unlock()
	if fk, ok := k.cache[id+"\x00"+normalize]; ok {
		return fk, nil
	}
	fk := &FieldKeys{
		Namespace: namespace,
		Field:     field,
		Normalize: normalize,
		aad:       []byte(id),
		enc:       map[byte]cipher.AEAD{},
		canary:    map[byte]cipher.AEAD{},
	}
	gen := CurrentGen
	encKey, err := k.derive(fmt.Sprintf("enc:v1:%d:%s", gen, id))
	if err != nil {
		return nil, err
	}
	canKey, err := k.derive(fmt.Sprintf("canary:v1:%d:%s", gen, id))
	if err != nil {
		return nil, err
	}
	if fk.enc[gen], err = newGCM(encKey); err != nil {
		return nil, err
	}
	if fk.canary[gen], err = newGCM(canKey); err != nil {
		return nil, err
	}
	if fk.bidx, err = k.derive(fmt.Sprintf("bidx:v1:%d:%s", gen, id)); err != nil {
		return nil, err
	}
	k.cache[id+"\x00"+normalize] = fk
	return fk, nil
}

func (k *Keyring) derive(info string) ([]byte, error) {
	out := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, k.root, nil, []byte(info)), out); err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	return out, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Encrypt seals plaintext with the field key.
func (f *FieldKeys) Encrypt(plaintext string) (string, error) {
	return f.seal(f.enc[CurrentGen], plaintext)
}

// EncryptCanary seals plaintext with the canary key. The result is
// indistinguishable from Encrypt's output without the keys.
func (f *FieldKeys) EncryptCanary(plaintext string) (string, error) {
	return f.seal(f.canary[CurrentGen], plaintext)
}

func (f *FieldKeys) seal(aead cipher.AEAD, plaintext string) (string, error) {
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("nonce: %w", err)
	}
	ct := aead.Seal(nil, nonce, []byte(plaintext), f.aad)
	return Envelope{Gen: CurrentGen, Nonce: nonce, Ciphertext: ct}.String(), nil
}

// Decrypt opens an envelope. It tries the field key, then the canary key;
// canary is true when only the canary key opened it.
func (f *FieldKeys) Decrypt(s string) (plaintext string, canary bool, err error) {
	env, err := ParseEnvelope(s)
	if err != nil {
		return "", false, err
	}
	enc, ok := f.enc[env.Gen]
	if !ok {
		return "", false, ErrUnknownGen
	}
	if pt, err := enc.Open(nil, env.Nonce, env.Ciphertext, f.aad); err == nil {
		return string(pt), false, nil
	}
	if pt, err := f.canary[env.Gen].Open(nil, env.Nonce, env.Ciphertext, f.aad); err == nil {
		return string(pt), true, nil
	}
	return "", false, ErrTampered
}

// BlindIndex returns the lowercase hex of the first 16 bytes of
// HMAC-SHA256(bidx key, normalize(value)).
func (f *FieldKeys) BlindIndex(value string) string {
	m := hmac.New(sha256.New, f.bidx)
	m.Write([]byte(Normalize(f.Normalize, value)))
	return hex.EncodeToString(m.Sum(nil)[:bidxLen])
}

// BlindIndexEqual compares two blind indexes in constant time.
func BlindIndexEqual(a, b string) bool { return hmac.Equal([]byte(a), []byte(b)) }

// Normalize applies a named normalizer.
func Normalize(name, s string) string {
	switch name {
	case "lower_trim":
		return strings.ToLower(strings.TrimSpace(s))
	case "digits_only":
		var b strings.Builder
		for _, r := range s {
			if r >= '0' && r <= '9' {
				b.WriteRune(r)
			}
		}
		return b.String()
	default:
		return s
	}
}
