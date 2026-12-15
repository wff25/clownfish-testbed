package component

import (
	"clownfish/src/utils/hashTools"
	"clownfish/src/utils/serialize"
)

type PersistenceJob struct {
	Key      hashTools.Hash
	Snapshot any
}

type AsyncPersistence struct {
	database Database
	jobs     chan PersistenceJob
}

func NewAsyncPersistence(database Database) *AsyncPersistence {
	if database == nil {
		return nil
	}
	p := &AsyncPersistence{database: database, jobs: make(chan PersistenceJob, 1024)}
	p.start()
	return p
}

func (p *AsyncPersistence) Submit(key hashTools.Hash, snapshot any) {
	if p == nil || p.database == nil || len(key) == 0 || snapshot == nil {
		return
	}
	job := PersistenceJob{Key: append(hashTools.Hash(nil), key...), Snapshot: snapshot}
	select {
	case p.jobs <- job:
		return
	default:
		p.persist(job)
		return
	}
}

func (p *AsyncPersistence) start() {
	go func() {
		for job := range p.jobs {
			p.persist(job)
		}
	}()
}

func (p *AsyncPersistence) persist(job PersistenceJob) {
	if p == nil || p.database == nil || len(job.Key) == 0 || job.Snapshot == nil {
		return
	}
	p.database.Put(job.Key, serialize.Serialize(job.Snapshot))
}
