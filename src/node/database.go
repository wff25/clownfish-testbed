package node

import (
	"errors"
	"log"
	"os"
	"path"

	"github.com/boltdb/bolt"
)

const defaultDatabaseBucket = "DataBase"

type DataBase struct {
	db *bolt.DB

	log      *log.Logger
	logLevel int
}

// NewDataBase opens or creates the Bolt database.
func NewDataBase(dbFile string, log *log.Logger, logLevel int) (*DataBase, error) {
	dbDir, _ := path.Split(dbFile)
	if dbDir != "" {
		if err := os.MkdirAll(dbDir, 0755); err != nil {
			return nil, err
		}
	}
	db, err := bolt.Open(dbFile, 0600, nil)
	if err != nil {
		return nil, err
	}

	database := &DataBase{
		db:       db,
		log:      log,
		logLevel: logLevel,
	}

	if err := db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(defaultDatabaseBucket))
		if bucket == nil {
			if _, err := tx.CreateBucket([]byte(defaultDatabaseBucket)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		db.Close()
		return nil, err
	}
	return database, nil
}

func (d *DataBase) Close() error {
	return d.db.Close()
}

func (d *DataBase) Put(key []byte, value []byte) error {
	return d.PutBucket(defaultDatabaseBucket, key, value)
}

func (d *DataBase) PutBatch(keys [][]byte, values [][]byte) error {
	return d.PutBatchBucket(defaultDatabaseBucket, keys, values)
}

func (d *DataBase) Get(key []byte) ([]byte, error) {
	return d.GetBucket(defaultDatabaseBucket, key)
}

func (d *DataBase) GetBatch(keys [][]byte) ([][]byte, error) {
	return d.GetBatchBucket(defaultDatabaseBucket, keys)
}

func (d *DataBase) View(key []byte, fn func(value []byte) error) error {
	return d.ViewBucket(defaultDatabaseBucket, key, fn)
}

func (d *DataBase) ViewBatch(keys [][]byte, fn func(values [][]byte) error) error {
	return d.ViewBatchBucket(defaultDatabaseBucket, keys, fn)
}

func (d *DataBase) Delete(key []byte) error {
	return d.DeleteBucket(defaultDatabaseBucket, key)
}

func (d *DataBase) DeleteBatch(keys [][]byte) error {
	return d.DeleteBatchBucket(defaultDatabaseBucket, keys)
}

// The outer lock already serializes writes.
func (d *DataBase) PutBucket(bucketName string, key []byte, value []byte) error {
	return d.db.Update(func(tx *bolt.Tx) error {
		dataBucket, err := getOrCreateBucket(tx, bucketName)
		if err != nil {
			return err
		}
		return dataBucket.Put(key, value)
	})
}

// PutBatchBucket writes the batch atomically.
func (d *DataBase) PutBatchBucket(bucketName string, keys [][]byte, values [][]byte) error {
	if len(keys) != len(values) {
		return errors.New("the length of keys and values must be the same")
	}
	return d.db.Update(func(tx *bolt.Tx) error {
		dataBucket, err := getOrCreateBucket(tx, bucketName)
		if err != nil {
			return err
		}
		for i := range keys {
			if err := dataBucket.Put(keys[i], values[i]); err != nil {
				return err
			}
		}
		return nil
	})
}

func (d *DataBase) GetBucket(bucketName string, key []byte) ([]byte, error) {
	var value []byte
	if err := d.db.View(func(tx *bolt.Tx) error {
		dataBucket := tx.Bucket([]byte(bucketName))
		if dataBucket == nil {
			return nil
		}
		v := dataBucket.Get(key)
		if v != nil {
			value = make([]byte, len(v))
			copy(value, v)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return value, nil
}

func (d *DataBase) GetBatchBucket(bucketName string, keys [][]byte) ([][]byte, error) {
	values := make([][]byte, len(keys))
	if err := d.db.View(func(tx *bolt.Tx) error {
		dataBucket := tx.Bucket([]byte(bucketName))
		if dataBucket == nil {
			return nil
		}
		for i, key := range keys {
			v := dataBucket.Get(key)
			if v != nil {
				values[i] = make([]byte, len(v))
				copy(values[i], v)
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return values, nil
}

func (d *DataBase) ViewBucket(bucketName string, key []byte, fn func(value []byte) error) error {
	return d.db.View(func(tx *bolt.Tx) error {
		dataBucket := tx.Bucket([]byte(bucketName))
		if dataBucket == nil {
			return fn(nil)
		}
		return fn(dataBucket.Get(key))
	})
}

func (d *DataBase) ViewBatchBucket(bucketName string, keys [][]byte, fn func(values [][]byte) error) error {
	return d.db.View(func(tx *bolt.Tx) error {
		values := make([][]byte, len(keys))
		dataBucket := tx.Bucket([]byte(bucketName))
		if dataBucket == nil {
			return fn(values)
		}
		for i, key := range keys {
			values[i] = dataBucket.Get(key)
		}
		return fn(values)
	})
}

func (d *DataBase) DeleteBucket(bucketName string, key []byte) error {
	return d.db.Batch(func(tx *bolt.Tx) error {
		dataBucket, err := getOrCreateBucket(tx, bucketName)
		if err != nil {
			return err
		}
		return dataBucket.Delete(key)
	})
}

func (d *DataBase) DeleteBatchBucket(bucketName string, keys [][]byte) error {
	return d.db.Batch(func(tx *bolt.Tx) error {
		dataBucket, err := getOrCreateBucket(tx, bucketName)
		if err != nil {
			return err
		}
		for _, key := range keys {
			if err := dataBucket.Delete(key); err != nil {
				return err
			}
		}
		return nil
	})
}

func getOrCreateBucket(tx *bolt.Tx, bucketName string) (*bolt.Bucket, error) {
	dataBucket := tx.Bucket([]byte(bucketName))
	if dataBucket != nil {
		return dataBucket, nil
	}
	return tx.CreateBucket([]byte(bucketName))
}
