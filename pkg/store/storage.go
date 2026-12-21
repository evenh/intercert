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
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
)

const (
	// leaseDuration is the time that a lock stays valid without a refresh. It is longer than a
	// usual failover of Postgres, so that another replica does not take a lock of a replica that
	// only lost its connection for some minutes.
	leaseDuration = 5 * time.Minute
	// ChannelUnlock is the Postgres notification channel for released locks. The payload is the
	// lock name. The listener of each replica must call [PostgresStorage.Unlocked] for it.
	ChannelUnlock = "certmagic_unlock"
	// lockRetryInterval is the longest time that Lock waits for a notification before it tries
	// again. A lease that expires sends no notification.
	lockRetryInterval = 5 * time.Second
	// encryptionKeySize is the size of an AES-256 key in bytes.
	encryptionKeySize = 32
	// refreshesPerLease is the number of lease refreshes in each lease time. With the lease
	// duration above, the period is 20 seconds.
	refreshesPerLease = 15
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
	db *sql.DB
	// aeads holds the current encryption key first, then the previous keys. Store uses the
	// current key. Load tries each key in this order.
	aeads  []cipher.AEAD
	owner  string // unique for each storage value, so each replica has its own locks
	logger *slog.Logger
	lease  time.Duration

	mu     sync.Mutex
	leases map[string]context.CancelFunc // lock name → stops the refresh goroutine
	// waiters holds the Lock calls that wait for a lock name.
	waiters map[string][]chan struct{}
}

// NewPostgresStorage returns a PostgresStorage for db. encryptionKey encrypts each new value.
// Load can also decrypt the values of previousKeys, for the time of a key rotation. Each key must
// be 32 bytes.
func NewPostgresStorage(db *sql.DB, encryptionKey []byte, logger *slog.Logger, previousKeys ...[]byte) (*PostgresStorage, error) {
	aeads := make([]cipher.AEAD, 0, 1+len(previousKeys))
	for _, key := range append([][]byte{encryptionKey}, previousKeys...) {
		if len(key) != encryptionKeySize {
			return nil, fmt.Errorf("the encryption key has %d bytes, it must have %d", len(key), encryptionKeySize)
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		aeads = append(aeads, aead)
	}
	return &PostgresStorage{
		db:      db,
		aeads:   aeads,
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
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO certmagic_data (storage_key, ciphertext, plaintext_size, modified) VALUES ($1, $2, $3, now())
		ON CONFLICT (storage_key) DO UPDATE SET ciphertext = excluded.ciphertext, plaintext_size = excluded.plaintext_size, modified = now()`,
		key, s.seal(key, value), len(value))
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
	err := s.db.QueryRowContext(ctx, "SELECT ciphertext FROM certmagic_data WHERE storage_key = $1", key).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, &fs.PathError{Op: "load", Path: key, Err: fs.ErrNotExist}
	}
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", key, err)
	}
	value, _, err := s.open(key, sealed)
	if err != nil {
		return nil, fmt.Errorf("decrypt %s: %w", key, err)
	}
	return value, nil
}

// seal encrypts value for key with the current encryption key. The result is nonce || ciphertext.
func (s *PostgresStorage) seal(key string, value []byte) []byte {
	nonce := make([]byte, s.aeads[0].NonceSize())
	_, _ = rand.Read(nonce) // rand.Read never returns an error.
	return s.aeads[0].Seal(nonce, nonce, value, []byte(key))
}

// open decrypts sealed for key. It tries the current encryption key first, then the previous keys.
// The bool is true if the current key decrypts the value.
func (s *PostgresStorage) open(key string, sealed []byte) ([]byte, bool, error) {
	for i, aead := range s.aeads {
		nonceSize := aead.NonceSize()
		if len(sealed) < nonceSize {
			return nil, false, errors.New("the stored value is too short")
		}
		if value, err := aead.Open(nil, sealed[:nonceSize], sealed[nonceSize:], []byte(key)); err == nil {
			return value, i == 0, nil
		}
	}
	return nil, false, errors.New("no configured encryption key decrypts the value")
}

// RotateEncryptionKey encrypts each stored value again with the current encryption key. It
// returns the number of values that it encrypted again and the number of values that used the
// current key already. All changes are in one transaction. If one value decrypts with no
// configured key, it changes nothing and returns an error.
// The modified time of a value does not change, so the replicas do not send the certificates again.
// ponytail: one transaction holds all values in memory. The table holds certificates, keys and
// accounts only, so it is small. Use batches with row locks if it holds many thousand values.
func (s *PostgresStorage) RotateEncryptionKey(ctx context.Context) (int, int, error) {
	var rewritten, current int
	err := InTx(ctx, s.db, func(tx *sql.Tx) error {
		// FOR UPDATE stops a concurrent Store of the same value until the commit.
		values, err := queryAll(ctx, tx, func(rows *sql.Rows) (storedValue, error) {
			var v storedValue
			err := rows.Scan(&v.key, &v.sealed)
			return v, err
		}, "SELECT storage_key, ciphertext FROM certmagic_data ORDER BY storage_key FOR UPDATE")
		if err != nil {
			return fmt.Errorf("read the stored values: %w", err)
		}
		for _, v := range values {
			value, isCurrent, openErr := s.open(v.key, v.sealed)
			if openErr != nil {
				return fmt.Errorf("decrypt %s: %w", v.key, openErr)
			}
			if isCurrent {
				current++
				continue
			}
			if _, err = tx.ExecContext(ctx, "UPDATE certmagic_data SET ciphertext = $2 WHERE storage_key = $1", v.key, s.seal(v.key, value)); err != nil {
				return fmt.Errorf("store %s: %w", v.key, err)
			}
			rewritten++
		}
		return nil
	})
	if err != nil {
		return 0, 0, fmt.Errorf("rotate the encryption key: %w", err)
	}
	return rewritten, current, nil
}

// storedValue is one row of certmagic_data.
type storedValue struct {
	key    string
	sealed []byte
}

// Delete removes key and all keys below it. A key that does not exist is not an error.
func (s *PostgresStorage) Delete(ctx context.Context, key string) error {
	ctx, cancel := bounded(ctx)
	defer cancel()
	_, err := s.db.ExecContext(ctx, "DELETE FROM certmagic_data WHERE storage_key = $1 OR starts_with(storage_key, $1 || '/')", key)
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
	err := s.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM certmagic_data WHERE storage_key = $1 OR starts_with(storage_key, $1 || '/'))", key).Scan(&exists)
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
	keys, err := queryAll(ctx, s.db, scanString, "SELECT storage_key FROM certmagic_data WHERE starts_with(storage_key, $1)", prefix)
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", dir, err)
	}
	found := map[string]struct{}{}
	for _, key := range keys {
		parts := strings.Split(strings.TrimPrefix(key, prefix), "/")
		if !recursive {
			parts = parts[:1]
		}
		for i := range parts { // each directory on the way, then the key itself
			found[prefix+strings.Join(parts[:i+1], "/")] = struct{}{}
		}
	}
	if len(found) == 0 {
		return nil, &fs.PathError{Op: "list", Path: dir, Err: fs.ErrNotExist}
	}
	return slices.Sorted(maps.Keys(found)), nil
}

// Stat returns information about key. A directory has IsTerminal false and the latest Modified
// time below it. If key does not exist, the error wraps [fs.ErrNotExist].
func (s *PostgresStorage) Stat(ctx context.Context, key string) (certmagic.KeyInfo, error) {
	ctx, cancel := bounded(ctx)
	defer cancel()
	info := certmagic.KeyInfo{Key: key, IsTerminal: true}
	err := s.db.QueryRowContext(ctx, "SELECT modified, plaintext_size FROM certmagic_data WHERE storage_key = $1", key).
		Scan(&info.Modified, &info.Size)
	if err == nil {
		return info, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return certmagic.KeyInfo{}, fmt.Errorf("stat %s: %w", key, err)
	}

	var modified sql.NullTime
	err = s.db.QueryRowContext(ctx, "SELECT max(modified) FROM certmagic_data WHERE starts_with(storage_key, $1 || '/')", key).Scan(&modified)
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
		INSERT INTO certmagic_locks (lock_name, holder, expires_at)
		VALUES ($1, $2, now() + make_interval(secs => $3))
		ON CONFLICT (lock_name) DO UPDATE SET holder = excluded.holder, expires_at = excluded.expires_at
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

// errLockLost tells that this replica does not hold a lock any more.
var errLockLost = errors.New("this replica does not hold the lock")

// keepLease refreshes the lease of name each lease time divided by refreshesPerLease, until Unlock
// or until the replica loses the lock.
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
				if errors.Is(err, errLockLost) {
					s.logger.ErrorContext(refreshCtx, "the replica lost the lock, and another replica can order the same name", "lock", name, "error", err)
					return
				}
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
		WHERE lock_name = $1 AND holder = $2`,
		name, s.owner, duration.Seconds())
	if err != nil {
		return fmt.Errorf("renew the lease of %s: %w", name, err)
	}
	n, err := result.RowsAffected()
	if err != nil || n == 0 {
		return fmt.Errorf("renew the lease of %s: %w", name, errLockLost)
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
		WITH released AS (DELETE FROM certmagic_locks WHERE lock_name = $1 AND holder = $2 RETURNING lock_name)
		SELECT pg_notify('`+ChannelUnlock+`', lock_name) FROM released`, name, s.owner)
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
	keys, err := queryAll(ctx, db, scanString,
		"SELECT storage_key FROM certmagic_data WHERE modified >= $1 AND storage_key LIKE 'certificates/%.crt'", since)
	if err != nil {
		return nil, fmt.Errorf("list the changed certificates: %w", err)
	}
	return keys, nil
}

func scanString(rows *sql.Rows) (string, error) {
	var s string
	err := rows.Scan(&s)
	return s, err
}
