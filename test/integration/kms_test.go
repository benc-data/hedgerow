//go:build integration

package integration

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/benc-data/hedgerow/internal/crypto"
	"github.com/benc-data/hedgerow/internal/keys"
	"github.com/benc-data/hedgerow/internal/policy"
)

// kmsEndpoint returns HEDGEROW_TEST_KMS_ENDPOINT, or starts LocalStack.
func kmsEndpoint(t *testing.T) string {
	if e := os.Getenv("HEDGEROW_TEST_KMS_ENDPOINT"); e != "" {
		return e
	}
	ctx := context.Background()
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        "localstack/localstack:4",
			Env:          map[string]string{"SERVICES": "kms"},
			ExposedPorts: []string{"4566/tcp"},
			WaitingFor:   wait.ForHTTP("/_localstack/health").WithPort("4566/tcp"),
		},
		Started: true,
	})
	if err != nil {
		t.Skipf("LocalStack unavailable (set HEDGEROW_TEST_KMS_ENDPOINT or run Docker): %v", err)
	}
	t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	ep, err := c.PortEndpoint(ctx, "4566/tcp", "http")
	if err != nil {
		t.Fatal(err)
	}
	return ep
}

// TestKMSLocalStack covers the aws-kms key provider end to end: keygen saves
// only a KMS-wrapped key, and the provider the proxy builds from the policy
// unwraps the same 32-byte key every time.
func TestKMSLocalStack(t *testing.T) {
	endpoint := kmsEndpoint(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	ctx := context.Background()
	client, _, err := keys.NewKMSClient(ctx, "us-east-1", endpoint)
	if err != nil {
		t.Fatal(err)
	}
	k, err := client.CreateKey(ctx, &kms.CreateKeyInput{})
	if err != nil {
		t.Fatal(err)
	}
	keyID := *k.KeyMetadata.KeyId
	wrapped := filepath.Join(t.TempDir(), "root.key.kms")
	if err := keys.GenerateKMS(ctx, client, keyID, wrapped); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(wrapped)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("wrapped key mode %o", st.Mode().Perm())
	}

	pol := &policy.Policy{Keys: policy.Keys{Provider: "aws-kms", AWSKMS: policy.AWSKMS{
		KeyID: keyID, WrappedRootKeyFile: wrapped, Region: "us-east-1", Endpoint: endpoint}}}
	prov, err := keys.FromPolicy(ctx, pol)
	if err != nil {
		t.Fatal(err)
	}
	k1, err := prov.RootKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := prov.RootKey(ctx)
	if len(k1) != keys.RootKeyLen || !bytes.Equal(k1, k2) {
		t.Fatalf("unwrapped keys differ or have the wrong length (%d)", len(k1))
	}
	raw, _ := os.ReadFile(wrapped)
	if bytes.Contains(raw, k1) {
		t.Fatal("wrapped file contains the plaintext key")
	}
	ring, err := crypto.NewKeyring(k1)
	if err != nil {
		t.Fatal(err)
	}
	fk, _ := ring.For("public.users", "email", "none")
	env, _ := fk.Encrypt("kms@example.com")
	ring2, _ := crypto.NewKeyring(k2)
	fk2, _ := ring2.For("public.users", "email", "none")
	if pt, _, err := fk2.Decrypt(env); err != nil || pt != "kms@example.com" {
		t.Fatalf("round trip through KMS-unwrapped keys: %v", err)
	}

	// A different KMS key cannot unwrap it.
	other, _ := client.CreateKey(ctx, &kms.CreateKeyInput{})
	pol.Keys.AWSKMS.KeyID = *other.KeyMetadata.KeyId
	prov, _ = keys.FromPolicy(ctx, pol)
	if _, err := prov.RootKey(ctx); err == nil {
		t.Fatal("unwrapped with the wrong KMS key")
	}
}
