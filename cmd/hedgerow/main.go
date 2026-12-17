// Command hedgerow is the migration CLI for databases protected by
// hedgerow-proxy. It scans for personal data, prepares schema, backfills
// ciphertext, verifies, plants canary decoys, and rolls back. It connects to
// the databases directly and never prints a protected value.
package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/benc-data/hedgerow/internal/brand"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/spf13/cobra"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/benc-data/hedgerow/internal/crypto"
	"github.com/benc-data/hedgerow/internal/decoy"
	"github.com/benc-data/hedgerow/internal/keys"
	"github.com/benc-data/hedgerow/internal/migrate"
	"github.com/benc-data/hedgerow/internal/policy"
)

type globals struct {
	policyPath string
	pgDSN      string
	mongoURI   string
	table      string
	collection string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := newRoot().ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "error:", migrate.Scrub(err))
		os.Exit(1)
	}
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func newRoot() *cobra.Command {
	g := &globals{}
	root := &cobra.Command{
		Use:           brand.CLI,
		Short:         "Scan, migrate and plant decoys for " + brand.Name + "-protected databases",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	pf := root.PersistentFlags()
	pf.StringVar(&g.policyPath, "policy", envOr(brand.Env("POLICY"), brand.PolicyFile), "policy file (env "+brand.Env("POLICY")+")")
	pf.StringVar(&g.pgDSN, "pg-dsn", os.Getenv(brand.Env("PG_DSN")), "PostgreSQL DSN with DDL rights (env "+brand.Env("PG_DSN")+")")
	pf.StringVar(&g.mongoURI, "mongo-uri", os.Getenv(brand.Env("MONGO_URI")), "MongoDB URI (env "+brand.Env("MONGO_URI")+")")

	target := func(c *cobra.Command) {
		c.Flags().StringVar(&g.table, "table", "", "only this PostgreSQL table (schema.table)")
		c.Flags().StringVar(&g.collection, "collection", "", "only this MongoDB collection (db.collection)")
	}

	root.AddCommand(keygenCmd(g), scanCmd(g))

	prepare := &cobra.Command{
		Use:   "prepare",
		Short: "Record original types and constraints, add blind-index columns and indexes",
		RunE: func(c *cobra.Command, _ []string) error {
			return g.each(c.Context(), func(ctx context.Context, e *migrate.Env, pg *pgx.Conn) error {
				return migrate.PGPrepare(ctx, e, pg, g.table)
			}, func(ctx context.Context, e *migrate.Env, m *mongo.Client) error {
				return migrate.MongoPrepare(ctx, e, m, g.collection)
			})
		},
	}
	target(prepare)

	var bopts migrate.BackfillOptions
	backfill := &cobra.Command{
		Use:   "backfill",
		Short: "Encrypt existing plaintext values in place (resumable)",
		RunE: func(c *cobra.Command, _ []string) error {
			return g.each(c.Context(), func(ctx context.Context, e *migrate.Env, pg *pgx.Conn) error {
				return migrate.PGBackfill(ctx, e, pg, g.table, bopts)
			}, func(ctx context.Context, e *migrate.Env, m *mongo.Client) error {
				return migrate.MongoBackfill(ctx, e, m, g.collection, bopts)
			})
		},
	}
	backfill.Flags().IntVar(&bopts.Batch, "batch", 500, "rows per batch")
	backfill.Flags().DurationVar(&bopts.Pause, "pause", 50*time.Millisecond, "pause between batches")
	target(backfill)

	var sample int
	verify := &cobra.Command{
		Use:   "verify",
		Short: "Check that no plaintext remains and a random sample decrypts",
		RunE: func(c *cobra.Command, _ []string) error {
			failed := false
			err := g.each(c.Context(), func(ctx context.Context, e *migrate.Env, pg *pgx.Conn) error {
				reps, err := migrate.PGVerify(ctx, e, pg, g.table, sample)
				failed = failed || anyFailed(reps)
				return err
			}, func(ctx context.Context, e *migrate.Env, m *mongo.Client) error {
				reps, err := migrate.MongoVerify(ctx, e, m, g.collection, sample)
				failed = failed || anyFailed(reps)
				return err
			})
			if err == nil && failed {
				return errors.New("verification failed")
			}
			return err
		},
	}
	verify.Flags().IntVar(&sample, "sample", 200, "rows to decrypt and check per table")
	target(verify)

	var ropts migrate.RollbackOptions
	rollback := &cobra.Command{
		Use:   "rollback",
		Short: "Decrypt everything and restore original types and constraints",
		RunE: func(c *cobra.Command, _ []string) error {
			return g.each(c.Context(), func(ctx context.Context, e *migrate.Env, pg *pgx.Conn) error {
				return migrate.PGRollback(ctx, e, pg, g.table, ropts)
			}, func(ctx context.Context, e *migrate.Env, m *mongo.Client) error {
				return migrate.MongoRollback(ctx, e, m, g.collection, ropts)
			})
		},
	}
	rollback.Flags().IntVar(&ropts.Batch, "batch", 500, "rows per batch")
	rollback.Flags().DurationVar(&ropts.Pause, "pause", 0, "pause between batches")
	rollback.Flags().BoolVar(&ropts.KeepDecoys, "keep-decoys", false, "keep canary rows as plaintext instead of deleting them")
	target(rollback)

	root.AddCommand(prepare, backfill, verify, rollback, decoyCmd(g))
	return root
}

func anyFailed(reps []migrate.VerifyReport) bool {
	for _, r := range reps {
		if !r.OK() {
			return true
		}
	}
	return false
}

func (g *globals) load(ctx context.Context) (*policy.Policy, *crypto.Keyring, error) {
	pol, err := policy.Load(g.policyPath)
	if err != nil {
		return nil, nil, err
	}
	kp, err := keys.FromPolicy(ctx, pol)
	if err != nil {
		return nil, nil, err
	}
	root, err := kp.RootKey(ctx)
	if err != nil {
		return nil, nil, err
	}
	ring, err := crypto.NewKeyring(root)
	for i := range root {
		root[i] = 0
	}
	return pol, ring, err
}

func (g *globals) pgConn(ctx context.Context) (*pgx.Conn, error) {
	if g.pgDSN == "" {
		return nil, fmt.Errorf("set --pg-dsn or %s (a direct connection, not the proxy)", brand.Env("PG_DSN"))
	}
	return pgx.Connect(ctx, g.pgDSN)
}

func (g *globals) mongoClient(ctx context.Context) (*mongo.Client, error) {
	if g.mongoURI == "" {
		return nil, fmt.Errorf("set --mongo-uri or %s (a direct connection, not the proxy)", brand.Env("MONGO_URI"))
	}
	c, err := mongo.Connect(options.Client().ApplyURI(g.mongoURI))
	if err != nil {
		return nil, err
	}
	return c, c.Ping(ctx, nil)
}

// each runs fn for PostgreSQL and/or MongoDB, as the policy and the
// --table / --collection flags select.
func (g *globals) each(ctx context.Context,
	pgFn func(context.Context, *migrate.Env, *pgx.Conn) error,
	mongoFn func(context.Context, *migrate.Env, *mongo.Client) error) error {
	pol, ring, err := g.load(ctx)
	if err != nil {
		return err
	}
	env := &migrate.Env{Policy: pol, Keys: ring, Out: os.Stdout}
	doPG := pol.Postgres != nil && g.collection == ""
	doMongo := pol.Mongo != nil && g.table == ""
	if !doPG && !doMongo {
		return errors.New("nothing selected: check the policy and the --table / --collection flags")
	}
	if doPG {
		conn, err := g.pgConn(ctx)
		if err != nil {
			return err
		}
		err = pgFn(ctx, env, conn)
		_ = conn.Close(context.Background())
		if err != nil {
			return err
		}
	}
	if doMongo {
		c, err := g.mongoClient(ctx)
		if err != nil {
			return err
		}
		err = mongoFn(ctx, env, c)
		_ = c.Disconnect(context.Background())
		if err != nil {
			return err
		}
	}
	return nil
}

func keygenCmd(g *globals) *cobra.Command {
	var provider, out, keyID, region, endpoint string
	c := &cobra.Command{
		Use:   "keygen",
		Short: "Write a new local root key (mode 0600) or a KMS-wrapped key",
		RunE: func(c *cobra.Command, _ []string) error {
			if pol, err := policy.Load(g.policyPath); err == nil {
				if provider == "" {
					provider = pol.Keys.Provider
				}
				if out == "" && provider == "local" {
					out = pol.Keys.Local.RootKeyFile
				}
				if out == "" && provider == "aws-kms" {
					out = pol.Keys.AWSKMS.WrappedRootKeyFile
				}
				if keyID == "" {
					keyID = pol.Keys.AWSKMS.KeyID
				}
				if region == "" {
					region = pol.Keys.AWSKMS.Region
				}
				if endpoint == "" {
					endpoint = pol.Keys.AWSKMS.Endpoint
				}
			}
			if out == "" {
				return errors.New("--out is required")
			}
			switch provider {
			case "", "local":
				if err := keys.GenerateLocal(out); err != nil {
					return err
				}
				fmt.Printf("wrote a new root key to %s (mode 0600); keep it out of version control\n", out)
			case "aws-kms":
				if keyID == "" {
					return errors.New("--key-id is required for aws-kms")
				}
				client, _, err := keys.NewKMSClient(c.Context(), region, envOr("AWS_ENDPOINT_URL", endpoint))
				if err != nil {
					return err
				}
				if err := keys.GenerateKMS(c.Context(), client, keyID, out); err != nil {
					return err
				}
				fmt.Printf("wrote a KMS-wrapped root key to %s; only KMS can unwrap it\n", out)
			default:
				return fmt.Errorf("unknown provider %q", provider)
			}
			return nil
		},
	}
	c.Flags().StringVar(&provider, "provider", "", "local or aws-kms (default from the policy, else local)")
	c.Flags().StringVar(&out, "out", "", "output file (default from the policy)")
	c.Flags().StringVar(&keyID, "key-id", "", "KMS key id or alias")
	c.Flags().StringVar(&region, "region", "", "AWS region")
	c.Flags().StringVar(&endpoint, "endpoint", "", "KMS endpoint override (LocalStack)")
	return c
}

func scanCmd(g *globals) *cobra.Command {
	var sample int
	var out, pgUpstream, mongoUpstream string
	var force bool
	c := &cobra.Command{
		Use:   "scan",
		Short: "Sample text fields, flag likely personal data and write a draft policy",
		RunE: func(c *cobra.Command, _ []string) error {
			ctx := c.Context()
			if g.pgDSN == "" && g.mongoURI == "" {
				return errors.New("set --pg-dsn and/or --mongo-uri")
			}
			in := migrate.DraftInput{PGUpstream: pgUpstream, MongoUpstream: mongoUpstream}
			if g.pgDSN != "" {
				conn, err := g.pgConn(ctx)
				if err != nil {
					return err
				}
				in.PGFindings, in.PGPrimaryKeys, err = migrate.PGScan(ctx, conn, sample)
				_ = conn.Close(context.Background())
				if err != nil {
					return err
				}
			}
			if g.mongoURI != "" {
				client, err := g.mongoClient(ctx)
				if err != nil {
					return err
				}
				in.MongoFindings, err = migrate.MongoScan(ctx, client, sample)
				_ = client.Disconnect(context.Background())
				if err != nil {
					return err
				}
			}
			for _, f := range append(append([]migrate.Finding{}, in.PGFindings...), in.MongoFindings...) {
				if f.ByName {
					fmt.Printf("scan: %s.%s: column name suggests %s\n", f.Namespace, f.Field, f.Kind)
					continue
				}
				fmt.Printf("scan: %s.%s looks like %s (%d/%d sampled values)\n", f.Namespace, f.Field, f.Kind, f.Matched, f.Sampled)
			}
			flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
			if force {
				flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
			}
			f, err := os.OpenFile(out, flags, 0o600)
			if err != nil {
				return fmt.Errorf("%w (use --force to overwrite)", err)
			}
			defer func() { _ = f.Close() }()
			if err := migrate.WriteDraftPolicy(f, in); err != nil {
				return err
			}
			fmt.Printf("scan: wrote draft policy to %s\n", out)
			return nil
		},
	}
	c.Flags().IntVar(&sample, "sample", 1000, "rows or documents to sample per table or collection")
	c.Flags().StringVar(&out, "out", brand.DraftPolicyFile, "where to write the draft policy")
	c.Flags().StringVar(&pgUpstream, "pg-upstream", "", "host:port the proxy should use for PostgreSQL")
	c.Flags().StringVar(&mongoUpstream, "mongo-upstream", "", "host:port the proxy should use for MongoDB")
	c.Flags().BoolVar(&force, "force", false, "overwrite the output file")
	return c
}

func decoyCmd(g *globals) *cobra.Command {
	root := &cobra.Command{Use: "decoy", Short: "Plant, list or remove canary records"}
	denv := func(ctx context.Context) (*decoy.Env, error) {
		pol, ring, err := g.load(ctx)
		if err != nil {
			return nil, err
		}
		return &decoy.Env{Policy: pol, Keys: ring, Out: os.Stdout}, nil
	}
	run := func(c *cobra.Command, pgFn func(context.Context, *decoy.Env, *pgx.Conn) error, mFn func(context.Context, *decoy.Env, *mongo.Client) error) error {
		ctx := c.Context()
		if (g.table == "") == (g.collection == "") {
			return errors.New("give exactly one of --table or --collection")
		}
		env, err := denv(ctx)
		if err != nil {
			return err
		}
		if g.table != "" {
			conn, err := g.pgConn(ctx)
			if err != nil {
				return err
			}
			defer func() { _ = conn.Close(context.Background()) }()
			return pgFn(ctx, env, conn)
		}
		client, err := g.mongoClient(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = client.Disconnect(context.Background()) }()
		return mFn(ctx, env, client)
	}

	var count int
	plant := &cobra.Command{
		Use:   "plant",
		Short: "Insert realistic canary rows or documents",
		RunE: func(c *cobra.Command, _ []string) error {
			return run(c, func(ctx context.Context, e *decoy.Env, conn *pgx.Conn) error {
				_, err := decoy.PGPlant(ctx, e, conn, g.table, count)
				return err
			}, func(ctx context.Context, e *decoy.Env, m *mongo.Client) error {
				_, err := decoy.MongoPlant(ctx, e, m, g.collection, count)
				return err
			})
		},
	}
	plant.Flags().IntVar(&count, "count", 5, "how many canaries to plant")

	list := &cobra.Command{
		Use:   "list",
		Short: "List canary primary keys (found by trial decryption)",
		RunE: func(c *cobra.Command, _ []string) error {
			show := func(ids []any) {
				fmt.Printf("decoy: %d canaries\n", len(ids))
				for _, id := range ids {
					fmt.Printf("  %v\n", id)
				}
			}
			return run(c, func(ctx context.Context, e *decoy.Env, conn *pgx.Conn) error {
				ids, err := decoy.PGList(ctx, e, conn, g.table)
				show(ids)
				return err
			}, func(ctx context.Context, e *decoy.Env, m *mongo.Client) error {
				ids, err := decoy.MongoList(ctx, e, m, g.collection)
				show(ids)
				return err
			})
		},
	}
	remove := &cobra.Command{
		Use:   "remove",
		Short: "Delete every canary",
		RunE: func(c *cobra.Command, _ []string) error {
			return run(c, func(ctx context.Context, e *decoy.Env, conn *pgx.Conn) error {
				_, err := decoy.PGRemove(ctx, e, conn, g.table)
				return err
			}, func(ctx context.Context, e *decoy.Env, m *mongo.Client) error {
				_, err := decoy.MongoRemove(ctx, e, m, g.collection)
				return err
			})
		},
	}
	for _, c := range []*cobra.Command{plant, list, remove} {
		c.Flags().StringVar(&g.table, "table", "", "PostgreSQL table (schema.table)")
		c.Flags().StringVar(&g.collection, "collection", "", "MongoDB collection (db.collection)")
		root.AddCommand(c)
	}
	return root
}
