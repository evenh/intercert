package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// testDB returns a database in a new schema of the server at INTERCERT_TEST_DATABASE_URL.
// If the variable is not set, the test skips.
func testDB(t *testing.T) *sql.DB {
	t.Helper()
	url := testDatabaseURL(t)
	return connectSchema(t, url, createSchema(t, url))
}

func testDatabaseURL(t *testing.T) string {
	t.Helper()
	url := os.Getenv("INTERCERT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("INTERCERT_TEST_DATABASE_URL is not set")
	}
	return url
}

// createSchema creates a new schema and removes it at the end of the test.
func createSchema(t *testing.T, url string) string {
	t.Helper()
	schema := "test_" + randomHex(t, 8)
	quoted := pgx.Identifier{schema}.Sanitize()
	exec := func(ctx context.Context, sql string) error {
		conn, err := pgx.Connect(ctx, url)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close(context.Background()) }()
		_, err = conn.Exec(ctx, sql)
		return err
	}
	if err := exec(t.Context(), "CREATE SCHEMA "+quoted); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := exec(context.Background(), "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Error(err)
		}
	})
	return schema
}

// connectSchema opens the database with search_path set to schema. Open applies the migrations.
func connectSchema(t *testing.T, url, schema string) *sql.DB {
	t.Helper()
	cfg, err := pgx.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["search_path"] = schema
	db, err := openConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func newTestStorage(t *testing.T, db *sql.DB, key []byte, previousKeys ...[]byte) *PostgresStorage {
	t.Helper()
	s, err := NewPostgresStorage(db, key, slog.New(slog.DiscardHandler), previousKeys...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func testKey(fill byte) []byte { return bytes.Repeat([]byte{fill}, encryptionKeySize) }

func TestMigrateIsIdempotentAndConcurrent(t *testing.T) {
	t.Parallel()
	url := testDatabaseURL(t)
	schema := createSchema(t, url)
	var wg sync.WaitGroup
	dbs := make([]*sql.DB, 3)
	for i := range dbs {
		wg.Go(func() { dbs[i] = connectSchema(t, url, schema) })
	}
	wg.Wait()
	var rows int
	if err := dbs[0].QueryRowContext(t.Context(), "SELECT count(*) FROM schema_version").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	files, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	if rows != len(files) {
		t.Fatalf("schema_version has %d rows, want one for each of the %d migrations", rows, len(files))
	}
}

// seededStorage returns a storage with a fixed set of keys.
func seededStorage(t *testing.T) *PostgresStorage {
	t.Helper()
	s := newTestStorage(t, testDB(t), testKey(1))
	for key, value := range map[string]string{
		"acme/ca/sites/a.example.com/a.example.com.crt": "cert-a",
		"acme/ca/sites/a.example.com/a.example.com.key": "key-a",
		"acme/ca/sites/b.example.com/b.example.com.crt": "cert-b",
		"acme/ca/users/admin/admin.json":                "account",
		"acmex":                                         "a key that shares a prefix with acme",
	} {
		if err := s.Store(t.Context(), key, []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func TestStorageLoadAndStore(t *testing.T) {
	t.Parallel()
	s := seededStorage(t)
	ctx := t.Context()
	if _, err := s.Load(ctx, "missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Load(missing) error = %v, want fs.ErrNotExist", err)
	}
	if err := s.Store(ctx, "acmex", []byte("overwritten")); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Load(ctx, "acmex"); err != nil || string(got) != "overwritten" {
		t.Fatalf("Load(acmex) = %q, %v", got, err)
	}
}

func TestStorageExists(t *testing.T) {
	t.Parallel()
	s := seededStorage(t)
	for key, want := range map[string]bool{
		"acme/ca/sites/a.example.com/a.example.com.crt": true,
		"acme/ca/sites": true,
		"acme/ca/site":  false,
		"missing":       false,
	} {
		if got := s.Exists(t.Context(), key); got != want {
			t.Errorf("Exists(%q) = %v, want %v", key, got, want)
		}
	}
}

func TestStorageList(t *testing.T) {
	t.Parallel()
	s := seededStorage(t)
	ctx := t.Context()
	got, err := s.List(ctx, "acme/ca/sites", false)
	want := []string{"acme/ca/sites/a.example.com", "acme/ca/sites/b.example.com"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("List(sites, false) = %v, %v, want %v", got, err, want)
	}
	got, err = s.List(ctx, "acme/ca/sites/", true)
	want = []string{
		"acme/ca/sites/a.example.com",
		"acme/ca/sites/a.example.com/a.example.com.crt",
		"acme/ca/sites/a.example.com/a.example.com.key",
		"acme/ca/sites/b.example.com",
		"acme/ca/sites/b.example.com/b.example.com.crt",
	}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("List(sites, true) = %v, %v, want %v", got, err, want)
	}
	if _, err = s.List(ctx, "missing", true); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("List(missing) error = %v, want fs.ErrNotExist", err)
	}
}

func TestStorageStat(t *testing.T) {
	t.Parallel()
	s := seededStorage(t)
	ctx := t.Context()
	info, err := s.Stat(ctx, "acme/ca/users/admin/admin.json")
	if err != nil || !info.IsTerminal || info.Size != int64(len("account")) || info.Modified.IsZero() {
		t.Errorf("Stat(file) = %+v, %v", info, err)
	}
	info, err = s.Stat(ctx, "acme/ca/users")
	if err != nil || info.IsTerminal || info.Modified.IsZero() {
		t.Errorf("Stat(directory) = %+v, %v", info, err)
	}
	if _, err = s.Stat(ctx, "missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Stat(missing) error = %v, want fs.ErrNotExist", err)
	}
}

func TestStorageDelete(t *testing.T) {
	t.Parallel()
	s := seededStorage(t)
	ctx := t.Context()
	if err := s.Delete(ctx, "acme/ca/sites/a.example.com"); err != nil {
		t.Fatal(err)
	}
	if s.Exists(ctx, "acme/ca/sites/a.example.com") || !s.Exists(ctx, "acme/ca/sites/b.example.com") {
		t.Error("Delete of a directory did not remove exactly the keys below it")
	}
	if err := s.Delete(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	if !s.Exists(ctx, "acmex") {
		t.Error("Delete(acme) removed acmex, which only shares a prefix")
	}
	if err := s.Delete(ctx, "missing"); err != nil {
		t.Errorf("Delete(missing) = %v, want nil", err)
	}
}

func TestStorageEncryptsValues(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	s := newTestStorage(t, db, testKey(1))
	secret := []byte("-----BEGIN PRIVATE KEY-----")
	if err := s.Store(ctx, "a", secret); err != nil {
		t.Fatal(err)
	}

	var raw []byte
	if err := db.QueryRowContext(ctx, "SELECT ciphertext FROM certmagic_data WHERE storage_key = 'a'").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, secret) {
		t.Fatal("the database holds the plaintext")
	}
	if _, err := newTestStorage(t, db, testKey(2)).Load(ctx, "a"); err == nil {
		t.Fatal("a different encryption key decrypted the value")
	}
	// A value copied to a different key must not decrypt: the key is the associated data.
	if _, err := db.ExecContext(ctx, "INSERT INTO certmagic_data (storage_key, ciphertext, plaintext_size) VALUES ('b', $1, 0)", raw); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(ctx, "b"); err == nil {
		t.Fatal("a value moved to a different key decrypted")
	}
}

func TestStorageLocks(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	first, second := newTestStorage(t, db, testKey(1)), newTestStorage(t, db, testKey(1))

	if ok, err := first.TryLock(ctx, "issue_cert_a"); err != nil || !ok {
		t.Fatalf("first TryLock = %v, %v, want true", ok, err)
	}
	if ok, err := second.TryLock(ctx, "issue_cert_a"); err != nil || ok {
		t.Fatalf("second TryLock on a held lock = %v, %v, want false", ok, err)
	}
	if err := second.RenewLockLease(ctx, "issue_cert_a", time.Minute); err == nil {
		t.Fatal("a storage renewed a lease that it does not hold")
	}
	if err := first.RenewLockLease(ctx, "issue_cert_a", time.Minute); err != nil {
		t.Fatalf("the holder cannot renew its lease: %v", err)
	}

	// Lock waits for Unlock of the holder. The unlock notification wakes it before
	// lockRetryInterval. The listener of the replica gives the notification to the storage.
	listenCtx, stopListening := context.WithCancel(ctx)
	defer stopListening()
	go Listen(listenCtx, db, slog.New(slog.DiscardHandler), func(channel, payload string) {
		if channel == ChannelUnlock {
			second.Unlocked(payload)
		}
	}, nil)
	time.Sleep(200 * time.Millisecond) // The listener must run before the Unlock.
	locked := make(chan error, 1)
	go func() { locked <- second.Lock(ctx, "issue_cert_a") }()
	select {
	case err := <-locked:
		t.Fatalf("Lock returned %v while the lock was held", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := first.Unlock(ctx, "issue_cert_a"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-locked:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(lockRetryInterval / 2):
		t.Fatal("Lock did not return soon after Unlock: the notification did not arrive")
	}
	if err := second.Unlock(ctx, "issue_cert_a"); err != nil {
		t.Fatal(err)
	}
}

func TestStorageLockStopsOnCancel(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	first, second := newTestStorage(t, db, testKey(1)), newTestStorage(t, db, testKey(1))
	if ok, err := first.TryLock(t.Context(), "issue_cert_c"); err != nil || !ok {
		t.Fatalf("TryLock = %v, %v", ok, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if err := second.Lock(ctx, "issue_cert_c"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Lock with a canceled ctx = %v, want context.DeadlineExceeded", err)
	}
	if err := first.Unlock(t.Context(), "issue_cert_c"); err != nil {
		t.Fatal(err)
	}
}

// TestStorageExpiredLease makes sure that an expired lease is free, for example after a replica
// stops without Unlock.
func TestStorageExpiredLease(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	first, second := newTestStorage(t, db, testKey(1)), newTestStorage(t, db, testKey(1))
	if ok, err := first.TryLock(ctx, "issue_cert_b"); err != nil || !ok {
		t.Fatalf("TryLock = %v, %v", ok, err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE certmagic_locks SET expires_at = now() - interval '1 second' WHERE lock_name = 'issue_cert_b'"); err != nil {
		t.Fatal(err)
	}
	if ok, err := second.TryLock(ctx, "issue_cert_b"); err != nil || !ok {
		t.Fatalf("TryLock on an expired lease = %v, %v, want true", ok, err)
	}
	if err := first.Unlock(ctx, "issue_cert_b"); err != nil {
		t.Fatal(err)
	}
	if ok, err := first.TryLock(ctx, "issue_cert_b"); err != nil || ok {
		t.Fatal("Unlock by a storage that lost the lease released the lock of the new holder")
	}
	if err := second.Unlock(ctx, "issue_cert_b"); err != nil {
		t.Fatal(err)
	}
}

func TestStorageKeepsLeaseUntilUnlock(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	holder, other := newTestStorage(t, db, testKey(1)), newTestStorage(t, db, testKey(1))
	holder.lease = 2 * time.Second // the refresh runs every 2/3 s

	lockCtx, cancel := context.WithCancel(ctx)
	if ok, err := holder.TryLock(lockCtx, "renew"); err != nil || !ok {
		t.Fatalf("TryLock = %v, %v", ok, err)
	}
	cancel()                     // The lock must outlive the ctx of TryLock.
	time.Sleep(3 * holder.lease) // ponytail: real time, because the lease clock is in Postgres.
	if ok, err := other.TryLock(ctx, "renew"); err != nil || ok {
		t.Fatalf("the lease expired while the holder kept the lock: %v, %v", ok, err)
	}
	if err := holder.Unlock(ctx, "renew"); err != nil {
		t.Fatal(err)
	}
}

func TestNewPostgresStorageRejectsShortKey(t *testing.T) {
	t.Parallel()
	if _, err := NewPostgresStorage(nil, make([]byte, 16), slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("accepted a 16-byte key")
	}
}

func TestReadEncryptionKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for name, tc := range map[string]struct {
		contents string
		wantErr  bool
	}{
		"valid with newline": {contents: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n"},
		"not base64":         {contents: "not base64!", wantErr: true},
		"16 bytes":           {contents: "AQEBAQEBAQEBAQEBAQEBAQ==", wantErr: true},
	} {
		path := dir + "/" + name
		if err := os.WriteFile(path, []byte(tc.contents), 0o600); err != nil {
			t.Fatal(err)
		}
		key, err := ReadEncryptionKey(path)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: error = %v, wantErr %v", name, err, tc.wantErr)
		}
		if err == nil && !bytes.Equal(key, testKey(1)) {
			t.Errorf("%s: key = %x", name, key)
		}
	}
}

// TestStoragePreviousKey makes sure that Load decrypts a value of the previous key, and that Store
// uses only the current key.
func TestStoragePreviousKey(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	if err := newTestStorage(t, db, testKey(1)).Store(ctx, "old", []byte("old value")); err != nil {
		t.Fatal(err)
	}
	s := newTestStorage(t, db, testKey(2), testKey(1))
	if got, err := s.Load(ctx, "old"); err != nil || string(got) != "old value" {
		t.Fatalf("Load with the previous key = %q, %v", got, err)
	}
	if err := s.Store(ctx, "new", []byte("new value")); err != nil {
		t.Fatal(err)
	}
	if got, err := newTestStorage(t, db, testKey(2)).Load(ctx, "new"); err != nil || string(got) != "new value" {
		t.Fatalf("Load with the current key only = %q, %v, want the value of Store", got, err)
	}
	if _, err := newTestStorage(t, db, testKey(1)).Load(ctx, "new"); err == nil {
		t.Fatal("Store used the previous key")
	}
}

// storedRows returns the ciphertext and the modified time of each value in db.
func storedRows(t *testing.T, db *sql.DB) map[string][2]string {
	t.Helper()
	rows, err := queryAll(t.Context(), db, func(rows *sql.Rows) ([3]string, error) {
		var r [3]string
		err := rows.Scan(&r[0], &r[1], &r[2])
		return r, err
	}, "SELECT storage_key, encode(ciphertext, 'hex'), modified::text FROM certmagic_data")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][2]string{}
	for _, r := range rows {
		got[r[0]] = [2]string{r[1], r[2]}
	}
	return got
}

// TestRotateEncryptionKey makes sure that the rotation encrypts each value with the current key,
// keeps the modified time, and changes nothing if a value decrypts with no key.
func TestRotateEncryptionKey(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	values := map[string]string{"a": "value a", "b/c": "value c", "d": ""}
	for key, value := range values {
		if err := newTestStorage(t, db, testKey(1)).Store(ctx, key, []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	// The rotation encrypts "0" again before it finds "a", which no key decrypts.
	if err := newTestStorage(t, db, testKey(3)).Store(ctx, "0", []byte("value 0")); err != nil {
		t.Fatal(err)
	}
	before := storedRows(t, db)
	if _, _, err := newTestStorage(t, db, testKey(2), testKey(3)).RotateEncryptionKey(ctx); err == nil {
		t.Fatal("the rotation with a wrong previous key gave no error")
	}
	if !maps.Equal(storedRows(t, db), before) {
		t.Fatal("a failed rotation changed the stored values")
	}
	if err := newTestStorage(t, db, testKey(3)).Delete(ctx, "0"); err != nil {
		t.Fatal(err)
	}

	rotated := newTestStorage(t, db, testKey(2), testKey(1))
	if err := rotated.Store(ctx, "e", []byte("value e")); err != nil {
		t.Fatal(err)
	}
	rewritten, current, err := rotated.RotateEncryptionKey(ctx)
	if err != nil || rewritten != len(values) || current != 1 {
		t.Fatalf("RotateEncryptionKey = %d, %d, %v, want %d, 1", rewritten, current, err, len(values))
	}
	after := storedRows(t, db)
	for key, value := range values {
		got, loadErr := newTestStorage(t, db, testKey(2)).Load(ctx, key)
		if loadErr != nil || string(got) != value {
			t.Errorf("Load(%s) with the new key only = %q, %v, want %q", key, got, loadErr, value)
		}
		if after[key][0] == before[key][0] || after[key][1] != before[key][1] {
			t.Errorf("%s: the ciphertext did not change or the modified time changed", key)
		}
	}
	if rewritten, current, err = rotated.RotateEncryptionKey(ctx); err != nil || rewritten != 0 || current != len(values)+1 {
		t.Fatalf("second RotateEncryptionKey = %d, %d, %v, want 0, %d", rewritten, current, err, len(values)+1)
	}
}
