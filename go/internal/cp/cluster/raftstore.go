// Package cluster encapsulates embedded hashicorp/raft consensus, custom
// bbolt raft.db LogStore/StableStore (no raft-boltdb), Cluster mTLS StreamLayer,
// deterministic FSM execution, and HWM anti-rollback enforcement
// (docs/design.md §Control plane HA, docs/security-spec.md §Cluster consensus).
package cluster

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/hashicorp/raft"
	"github.com/jacobcase/routesight/go/internal/platform"
	bolt "go.etcd.io/bbolt"
)

var (
	bucketRaftLogs = []byte("logs")
	bucketRaftConf = []byte("conf")
)

// BoltRaftStore implements raft.LogStore and raft.StableStore directly on
// bbolt with FreelistMapType and 0600 permissions (avoiding raft-boltdb).
type BoltRaftStore struct {
	db *bolt.DB
}

// OpenBoltRaftStore opens or initializes raft.db at path with 10s flock timeout and O_NOFOLLOW hardening.
func OpenBoltRaftStore(path string) (*BoltRaftStore, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if _, err := platform.HardenStateFile(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("harden raft.db %s: %w", path, err)
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{
		Timeout:      10 * time.Second,
		FreelistType: bolt.FreelistMapType,
	})
	if err != nil {
		return nil, fmt.Errorf("open raft.db %s: %w", path, err)
	}
	_ = os.Chmod(path, 0o600)
	err = db.Update(func(tx *bolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(bucketRaftLogs); err != nil {
			return err
		}
		_, err := tx.CreateBucketIfNotExists(bucketRaftConf)
		return err
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &BoltRaftStore{db: db}, nil
}

// Close closes raft.db.
func (b *BoltRaftStore) Close() error {
	if b.db == nil {
		return nil
	}
	return b.db.Close()
}

func (b *BoltRaftStore) FirstIndex() (uint64, error) {
	var idx uint64
	err := b.db.View(func(tx *bolt.Tx) error {
		k, _ := tx.Bucket(bucketRaftLogs).Cursor().First()
		if len(k) == 8 {
			idx = binary.BigEndian.Uint64(k)
		}
		return nil
	})
	return idx, err
}

func (b *BoltRaftStore) LastIndex() (uint64, error) {
	var idx uint64
	err := b.db.View(func(tx *bolt.Tx) error {
		k, _ := tx.Bucket(bucketRaftLogs).Cursor().Last()
		if len(k) == 8 {
			idx = binary.BigEndian.Uint64(k)
		}
		return nil
	})
	return idx, err
}

func (b *BoltRaftStore) GetLog(index uint64, log *raft.Log) error {
	return b.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bucketRaftLogs).Get(u64Key(index))
		if v == nil {
			return raft.ErrLogNotFound
		}
		return json.Unmarshal(v, log)
	})
}

func (b *BoltRaftStore) StoreLog(log *raft.Log) error {
	return b.StoreLogs([]*raft.Log{log})
}

func (b *BoltRaftStore) StoreLogs(logs []*raft.Log) error {
	return b.db.Update(func(tx *bolt.Tx) error {
		bk := tx.Bucket(bucketRaftLogs)
		for _, l := range logs {
			raw, err := json.Marshal(l)
			if err != nil {
				return err
			}
			if err := bk.Put(u64Key(l.Index), raw); err != nil {
				return err
			}
		}
		return nil
	})
}

func (b *BoltRaftStore) DeleteRange(min, max uint64) error {
	return b.db.Update(func(tx *bolt.Tx) error {
		bk := tx.Bucket(bucketRaftLogs)
		c := bk.Cursor()
		minK := u64Key(min)
		var toDelete [][]byte
		for k, _ := c.Seek(minK); k != nil; k, _ = c.Next() {
			if len(k) == 8 && binary.BigEndian.Uint64(k) > max {
				break
			}
			toDelete = append(toDelete, append([]byte(nil), k...))
		}
		for _, k := range toDelete {
			if err := bk.Delete(k); err != nil {
				return err
			}
		}
		return nil
	})
}

func (b *BoltRaftStore) Set(key, val []byte) error {
	return b.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketRaftConf).Put(key, val)
	})
}

func (b *BoltRaftStore) Get(key []byte) ([]byte, error) {
	var out []byte
	err := b.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bucketRaftConf).Get(key)
		if v == nil {
			return errors.New("not found")
		}
		out = append([]byte(nil), v...)
		return nil
	})
	return out, err
}

func (b *BoltRaftStore) SetUint64(key []byte, val uint64) error {
	return b.Set(key, u64Key(val))
}

func (b *BoltRaftStore) GetUint64(key []byte) (uint64, error) {
	raw, err := b.Get(key)
	if err != nil {
		return 0, err
	}
	if len(raw) != 8 {
		return 0, fmt.Errorf("invalid uint64 length %d", len(raw))
	}
	return binary.BigEndian.Uint64(raw), nil
}

func u64Key(v uint64) []byte {
	var k [8]byte
	binary.BigEndian.PutUint64(k[:], v)
	return k[:]
}
