package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
)

const (
	// leaseDuration is the time that a lock stays valid without a refresh.
	leaseDuration = time.Minute
	// ChannelUnlock is the Postgres notification channel for released locks. The payload is the
	// lock name. The listener of each replica must call [PostgresStorage.Unlocked] for it.
	ChannelUnlock = "certmagic_unlock"
	// lockRetryInterval is the longest time that Lock waits for a notification before it tries
	// again. A lease that expires sends no notification.
	lockRetryInterval = 5 * time.Second
	// encryptionKeySize is the size of an AES-256 key in bytes.
	encryptionKeySize = 32
	// refreshesPerLease is the number of lease refreshes in each lease time.
	refreshesPerLease = 3
)

// Interface checks: CertMagic uses these optional interfaces when a storage implements them.
var (
	_ certmagic.Storage          = (*PostgresStorage)(nil)
	_ certmagic.TryLocker        = (*PostgresStorage)(nil)
	_ certmagic.LockLeaseRenewer = (*PostgresStorage)(nil)
)

// PostgresStorage is a certmagic.Storage in Postgres. It encrypts each value with AES-256-GCM.
// The storage key is the associated data, so a value that moves to a different key does not
// decrypt. Locks are leases that a goroutine refreshes until Unlock.
type PostgresStorage struct {
	db     *sql.DB
	aead   cipher.AEAD
	owner  string // unique for each storage value, so each replica has its own locks
	logger *slog.Logger
	lease  time.Duration

	mu     sync.Mutex
	leases map[string]context.CancelFunc // lock name → stops the refresh goroutine
	// waiters holds the Lock calls that wait for a lock name.
	waiters map[string][]chan struct{}
}

// NewPostgresStorage returns a PostgresStorage for db. encryptionKey must be 32 bytes.
func NewPostgresStorage(db *sql.DB, encryptionKey []byte, logger *slog.Logger) (*PostgresStorage, error) {
	if len(encryptionKey) != encryptionKeySize {
		return nil, fmt.Errorf("the encryption key has %d bytes, it must have %d", len(encryptionKey), encryptionKeySize)
	}
	block, err := aes.NewCipher(encryptionKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &PostgresStorage{
		db:      db,
		aead:    aead,
		owner:   rand.Text(),
		logger:  logger,
		lease:   leaseDuration,
		leases:  map[string]context.CancelFunc{},
		waiters: map[string][]chan struct{}{},
	}, nil
}

// ReadEncryptionKey reads a base64-encoded 32-byte key from path.
// Make a key with: openssl rand -base64 32.
func ReadEncryptionKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the encryption key: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("decode the encryption key in %s: %w", path, err)
	}
	if len(key) != encryptionKeySize {
		return nil, fmt.Errorf("the encryption key in %s has %d bytes, it must have %d", path, len(key), encryptionKeySize)
	}
	return key, nil
}

// Store encrypts value and puts it at key.
func (s *PostgresStorage) Store(ctx context.Context, key string, value []byte) error {
	ctx, cancel := bounded(ctx)
	defer cancel()
	nonce := make([]byte, s.aead.NonceSize())
	_, _ = rand.Read(nonce) // rand.Read never returns an error.
	sealed := s.aead.Seal(nonce, nonce, value, []byte(key))
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO certmagic_data (key, value, size, modified) VALUES ($1, $2, $3, now())
		ON CONFLICT (key) DO UPDATE SET value = excluded.value, size = excluded.size, modified = now()`,
		key, sealed, len(value))
	if err != nil {
		return fmt.Errorf("store %s: %w", key, err)
	}
	return nil
}

// Load decrypts and returns the value at key. If key does not exist, the error wraps [fs.ErrNotExist].
func (s *PostgresStorage) Load(ctx context.Context, key string) ([]byte, error) {
	ctx, cancel := bounded(ctx)
	defer cancel()
	var sealed []byte
	err := s.db.QueryRowContext(ctx, "SELECT value FROM certmagic_data WHERE key = $1", key).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, &fs.PathError{Op: "load", Path: key, Err: fs.ErrNotExist}
	}
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", key, err)
	}
	nonceSize := s.aead.NonceSize()
	if len(sealed) < nonceSize {
		return nil, fmt.Errorf("load %s: the stored value is too short", key)
	}
	value, err := s.aead.Open(nil, sealed[:nonceSize], sealed[nonceSize:], []byte(key))
	if err != nil {
		return nil, fmt.Errorf("decrypt %s: %w", key, err)
	}
	return value, nil
}

// Delete removes key and all keys below it. A key that does not exist is not an error.
func (s *PostgresStorage) Delete(ctx context.Context, key string) error {
	ctx, cancel := bounded(ctx)
	defer cancel()
	_, err := s.db.ExecContext(ctx, "DELETE FROM certmagic_data WHERE key = $1 OR starts_with(key, $1 || '/')", key)
	if err != nil {
		return fmt.Errorf("delete %s: %w", key, err)
	}
	return nil
}

// Exists reports whether key is a value or a directory (a prefix of other keys).
func (s *PostgresStorage) Exists(ctx context.Context, key string) bool {
	ctx, cancel := bounded(ctx)
	defer cancel()
	var exists bool
	err := s.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM certmagic_data WHERE key = $1 OR starts_with(key, $1 || '/'))", key).Scan(&exists)
	return err == nil && exists
}

// List returns the keys below dir. If recursive is false, it returns only the direct children.
// Like certmagic.FileStorage, a recursive list includes the directories.
// If dir has no keys, the error wraps [fs.ErrNotExist].
func (s *PostgresStorage) List(ctx context.Context, dir string, recursive bool) ([]string, error) {
	ctx, cancel := bounded(ctx)
	defer cancel()
	prefix := ""
	if dir != "" {
		prefix = strings.TrimSuffix(dir, "/") + "/"
	}
	rows, err := s.db.QueryContext(ctx, "SELECT key FROM certmagic_data WHERE starts_with(key, $1)", prefix)
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", dir, err)
	}
	defer rows.Close()

	found := map[string]struct{}{}
	for rows.Next() {
		var key string
		if err = rows.Scan(&key); err != nil {
			return nil, fmt.Errorf("list %s: %w", dir, err)
		}
		parts := strings.Split(strings.TrimPrefix(key, prefix), "/")
		if !recursive {
			parts = parts[:1]
		}
		for i := range parts { // each directory on the way, then the key itself
			found[prefix+strings.Join(parts[:i+1], "/")] = struct{}{}
		}
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("list %s: %w", dir, err)
	}
	if len(found) == 0 {
		return nil, &fs.PathError{Op: "list", Path: dir, Err: fs.ErrNotExist}
	}
	keys := make([]string, 0, len(found))
	for key := range found {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys, nil
}

// Stat returns information about key. A directory has IsTerminal false and the latest Modified
// time below it. If key does not exist, the error wraps [fs.ErrNotExist].
func (s *PostgresStorage) Stat(ctx context.Context, key string) (certmagic.KeyInfo, error) {
	ctx, cancel := bounded(ctx)
	defer cancel()
	info := certmagic.KeyInfo{Key: key, IsTerminal: true}
	err := s.db.QueryRowContext(ctx, "SELECT modified, size FROM certmagic_data WHERE key = $1", key).
		Scan(&info.Modified, &info.Size)
	if err == nil {
		return info, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return certmagic.KeyInfo{}, fmt.Errorf("stat %s: %w", key, err)
	}

	var modified sql.NullTime
	err = s.db.QueryRowContext(ctx, "SELECT max(modified) FROM certmagic_data WHERE starts_with(key, $1 || '/')", key).Scan(&modified)
	if err != nil {
		return certmagic.KeyInfo{}, fmt.Errorf("stat %s: %w", key, err)
	}
	if !modified.Valid {
		return certmagic.KeyInfo{}, &fs.PathError{Op: "stat", Path: key, Err: fs.ErrNotExist}
	}
	return certmagic.KeyInfo{Key: key, Modified: modified.Time, IsTerminal: false}, nil
}

// Lock gets the lock for name. It waits until the lock is free or ctx is canceled.
// A waiting Lock holds no database connection. [PostgresStorage.Unlocked] wakes it when the
// holder releases the lock, and it tries again after lockRetryInterval in all cases, because a
// lease can expire without a notification.
func (s *PostgresStorage) Lock(ctx context.Context, name string) error {
	for {
		// Subscribe before TryLock, so that an Unlock between the two is not lost.
		wake, done := s.subscribe(name)
		locked, err := s.TryLock(ctx, name)
		if err != nil || locked {
			done()
			return err
		}
		select {
		case <-wake:
		case <-time.After(lockRetryInterval):
		case <-ctx.Done():
			done()
			return ctx.Err()
		}
		done()
	}
}

// subscribe returns a channel that Unlocked closes for name, and a function that ends the
// subscription.
func (s *PostgresStorage) subscribe(name string) (<-chan struct{}, func()) {
	wake := make(chan struct{})
	s.mu.Lock()
	s.waiters[name] = append(s.waiters[name], wake)
	s.mu.Unlock()
	return wake, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.waiters[name] = slices.DeleteFunc(s.waiters[name], func(c chan struct{}) bool { return c == wake })
		if len(s.waiters[name]) == 0 {
			delete(s.waiters, name)
		}
	}
}

// Unlocked wakes the Lock calls on this replica that wait for the lock name. The notification
// listener of the replica calls it for each message on [ChannelUnlock]. Unlock calls it for the
// locks of this replica.
func (s *PostgresStorage) Unlocked(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, wake := range s.waiters[name] {
		select {
		case <-wake: // Closed already.
		default:
			close(wake)
		}
	}
}

// TryLock gets the lock for name if it is free or its lease expired. It does not wait.
// When it gets the lock, a goroutine refreshes the lease until Unlock.
func (s *PostgresStorage) TryLock(ctx context.Context, name string) (bool, error) {
	ctx, cancel := bounded(ctx)
	defer cancel()
	// The database clock decides the lease, so the clocks of the replicas do not matter.
	result, err := s.db.ExecContext(ctx, `
		INSERT INTO certmagic_locks (name, owner, expires_at)
		VALUES ($1, $2, now() + make_interval(secs => $3))
		ON CONFLICT (name) DO UPDATE SET owner = excluded.owner, expires_at = excluded.expires_at
		WHERE certmagic_locks.expires_at < now()`,
		name, s.owner, s.lease.Seconds())
	if err != nil {
		return false, fmt.Errorf("lock %s: %w", name, err)
	}
	n, err := result.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	s.keepLease(ctx, name)
	return true, nil
}

// keepLease refreshes the lease of name at a third of the lease time, until Unlock.
// The goroutine does not stop when ctx is canceled: the lock lives until Unlock.
// If this replica gets name again after its lease expired, the old refresh stops.
// ponytail: the owner is the replica. CertMagic gives Unlock no token, so if a lease expires and
// another goroutine of the same replica gets the lock, the Unlock of the first releases it.
// The refresh makes an expiry rare. Fencing tokens need a change in CertMagic (certmagic#205).
func (s *PostgresStorage) keepLease(ctx context.Context, name string) {
	refreshCtx, stop := context.WithCancel(context.WithoutCancel(ctx))
	s.mu.Lock()
	if old, ok := s.leases[name]; ok {
		old()
	}
	s.leases[name] = stop
	s.mu.Unlock()

	go func() {
		ticker := time.NewTicker(s.lease / refreshesPerLease)
		defer ticker.Stop()
		for {
			select {
			case <-refreshCtx.Done():
				return
			case <-ticker.C:
				// A refresh that hangs, for example on a connection that the network dropped,
				// must not stop the next one.
				attemptCtx, cancel := context.WithTimeout(refreshCtx, s.lease/refreshesPerLease)
				err := s.RenewLockLease(attemptCtx, name, s.lease)
				cancel()
				if err != nil && refreshCtx.Err() == nil {
					s.logger.WarnContext(refreshCtx, "cannot refresh the lock lease", "lock", name, "error", err)
				}
			}
		}
	}()
}

// RenewLockLease sets the lease of the lock name to end after duration.
// It returns an error if this storage does not hold the lock.
func (s *PostgresStorage) RenewLockLease(ctx context.Context, name string, duration time.Duration) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE certmagic_locks SET expires_at = now() + make_interval(secs => $3)
		WHERE name = $1 AND owner = $2`,
		name, s.owner, duration.Seconds())
	if err != nil {
		return fmt.Errorf("renew the lease of %s: %w", name, err)
	}
	n, err := result.RowsAffected()
	if err != nil || n == 0 {
		return fmt.Errorf("renew the lease of %s: this replica does not hold the lock", name)
	}
	return nil
}

// Unlock stops the lease refresh and releases the lock name.
func (s *PostgresStorage) Unlock(ctx context.Context, name string) error {
	ctx, cancel := bounded(ctx)
	defer cancel()
	s.mu.Lock()
	if stop, ok := s.leases[name]; ok {
		stop()
		delete(s.leases, name)
	}
	s.mu.Unlock()

	// The notification wakes the Lock calls that wait for name, on all replicas.
	_, err := s.db.ExecContext(ctx, `
		WITH released AS (DELETE FROM certmagic_locks WHERE name = $1 AND owner = $2 RETURNING name)
		SELECT pg_notify('`+ChannelUnlock+`', name) FROM released`, name, s.owner)
	if err != nil {
		return fmt.Errorf("unlock %s: %w", name, err)
	}
	s.Unlocked(name)
	return nil
}

// storageTimeout is the longest time of one storage call that has no deadline. CertMagic calls
// the storage without a deadline in the background. Without a limit, a call on a connection that a
// failover left half-open waits until the kernel stops it, about 15 minutes, and it holds a
// connection of the pool for that time.
const storageTimeout = time.Minute

// bounded returns ctx with a deadline of storageTimeout if ctx has no deadline.
func bounded(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, storageTimeout)
}

// ChangedCertificates returns the keys of the certificate files in storage that changed at or
// after since. A key looks like certificates/<issuer>/<name>/<name>.crt.
func ChangedCertificates(ctx context.Context, db *sql.DB, since time.Time) ([]string, error) {
	rows, err := db.QueryContext(ctx,
		"SELECT key FROM certmagic_data WHERE modified >= $1 AND key LIKE 'certificates/%.crt'", since)
	if err != nil {
		return nil, fmt.Errorf("list the changed certificates: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var keys []string
	for rows.Next() {
		var key string
		if err = rows.Scan(&key); err != nil {
			return nil, fmt.Errorf("read a changed certificate: %w", err)
		}
		keys = append(keys, key)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("list the changed certificates: %w", err)
	}
	return keys, nil
}
