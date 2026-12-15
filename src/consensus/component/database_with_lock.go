package component

import "sync"

// DatabaseWithLock serializes reads and writes.
type DatabaseWithLock struct {
	Lock     sync.Mutex
	Database Database
}

func NewDatabaseWithLock(database Database) *DatabaseWithLock {
	return &DatabaseWithLock{Database: database}
}

func (db *DatabaseWithLock) Put(key, value []byte) error {
	db.Lock.Lock()
	defer db.Lock.Unlock()
	return db.Database.Put(key, value)
}

func (db *DatabaseWithLock) Get(key []byte) ([]byte, error) {
	db.Lock.Lock()
	defer db.Lock.Unlock()
	return db.Database.Get(key)
}
