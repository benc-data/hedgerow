// Package keys provides the root key from a local file or AWS KMS.
package keys

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/benc-data/hedgerow/internal/policy"
	"github.com/benc-data/hedgerow/internal/tlsconf"
)

// RootKeyLen is the size of the root key in bytes.
const RootKeyLen = 32

// KeyProvider supplies the root key. It is called once at startup and the
// result is held in memory only.
type KeyProvider interface {
	RootKey(ctx context.Context) ([]byte, error)
}

// FromPolicy builds the provider the policy names.
func FromPolicy(ctx context.Context, p *policy.Policy) (KeyProvider, error) {
	switch p.Keys.Provider {
	case "local":
		return &LocalFile{Path: p.Keys.Local.RootKeyFile}, nil
	case "aws-kms":
		client, rec, err := NewKMSClient(ctx, p.Keys.AWSKMS.Region, p.Keys.AWSKMS.Endpoint)
		if err != nil {
			return nil, err
		}
		return &AWSKMS{Client: client, KeyID: p.Keys.AWSKMS.KeyID, WrappedFile: p.Keys.AWSKMS.WrappedRootKeyFile, TLS: rec}, nil
	default:
		return nil, fmt.Errorf("unknown key provider %q", p.Keys.Provider)
	}
}

// LocalFile reads a base64 root key from a file with mode 0600 (or stricter).
type LocalFile struct {
	Path string
}

// RootKey implements KeyProvider.
func (l *LocalFile) RootKey(context.Context) ([]byte, error) {
	if err := checkPrivate(l.Path); err != nil {
		return nil, err
	}
	return readB64(l.Path, RootKeyLen)
}

func checkPrivate(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("root key file: %w", err)
	}
	if st.IsDir() {
		return fmt.Errorf("root key file %s is a directory", path)
	}
	if perm := st.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("root key file %s has mode %#o; it must be 0600 (chmod 600 %s)", path, perm, path)
	}
	return nil
}

func readB64(path string, wantLen int) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key file: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("key file %s is not valid base64", path)
	}
	if wantLen > 0 && len(key) != wantLen {
		return nil, fmt.Errorf("key file %s holds %d bytes, want %d", path, len(key), wantLen)
	}
	return key, nil
}

// writePrivate writes data to path with mode 0600, refusing to overwrite.
func writePrivate(path string, data []byte) error {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists; refusing to overwrite a key", path)
		}
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// GenerateLocal writes a new random root key to path (mode 0600).
func GenerateLocal(path string) error {
	key := make([]byte, RootKeyLen)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	enc := make([]byte, base64.StdEncoding.EncodedLen(len(key))+1)
	defer clear(enc)
	base64.StdEncoding.Encode(enc, key)
	enc[len(enc)-1] = '\n'
	// Best effort: the buffers are cleared once written, so the key is not
	// left in memory longer than needed.
	return writePrivate(path, enc)
}

// KMSAPI is the subset of the KMS client used here.
type KMSAPI interface {
	GenerateDataKey(ctx context.Context, in *kms.GenerateDataKeyInput, opts ...func(*kms.Options)) (*kms.GenerateDataKeyOutput, error)
	Decrypt(ctx context.Context, in *kms.DecryptInput, opts ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

// NewKMSClient builds a KMS client from the default AWS configuration.
// endpoint overrides the service URL (LocalStack); it may also come from
// AWS_ENDPOINT_URL. The SDK's HTTP client uses Go's default TLS settings,
// which offer hybrid post-quantum key exchange (X25519MLKEM768); the
// returned recorder reports what was negotiated.
func NewKMSClient(ctx context.Context, region, endpoint string) (*kms.Client, *tlsconf.RecordingClient, error) {
	rec := &tlsconf.RecordingClient{Client: &http.Client{Timeout: 30 * time.Second}}
	opts := []func(*config.LoadOptions) error{config.WithHTTPClient(rec)}
	if region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("aws config: %w", err)
	}
	return kms.NewFromConfig(cfg, func(o *kms.Options) {
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
		}
	}), rec, nil
}

// AWSKMS unwraps a KMS-wrapped root key at startup.
type AWSKMS struct {
	Client      KMSAPI
	KeyID       string
	WrappedFile string
	// TLS records how the client reached KMS (nil in tests with a fake
	// client).
	TLS *tlsconf.RecordingClient
}

// RootKey implements KeyProvider.
func (a *AWSKMS) RootKey(ctx context.Context) ([]byte, error) {
	wrapped, err := readB64(a.WrappedFile, 0)
	if err != nil {
		return nil, err
	}
	out, err := a.Client.Decrypt(ctx, &kms.DecryptInput{CiphertextBlob: wrapped, KeyId: aws.String(a.KeyID)})
	if err != nil {
		return nil, fmt.Errorf("kms decrypt: %w", err)
	}
	if len(out.Plaintext) != RootKeyLen {
		return nil, fmt.Errorf("kms returned a %d-byte key, want %d", len(out.Plaintext), RootKeyLen)
	}
	return out.Plaintext, nil
}

// GenerateKMS asks KMS for a new data key and saves only the wrapped copy.
func GenerateKMS(ctx context.Context, client KMSAPI, keyID, path string) error {
	out, err := client.GenerateDataKey(ctx, &kms.GenerateDataKeyInput{KeyId: aws.String(keyID), KeySpec: types.DataKeySpecAes256})
	if err != nil {
		return fmt.Errorf("kms generate data key: %w", err)
	}
	for i := range out.Plaintext {
		out.Plaintext[i] = 0
	}
	return writePrivate(path, []byte(base64.StdEncoding.EncodeToString(out.CiphertextBlob)+"\n"))
}
