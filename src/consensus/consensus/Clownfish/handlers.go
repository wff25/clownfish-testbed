package dag

import (
	"clownfish/src/consensus/component"
	"clownfish/src/utils/hashTools"
	"clownfish/src/utils/serialize"
)

type DatabaseWithLock = component.DatabaseWithLock

func NewDatabaseWithLock(database component.Database) *DatabaseWithLock {
	return component.NewDatabaseWithLock(database)
}

type HandlerDigest struct {
	name string
	hash hashTools.Hash
}

type Handlers struct {
	handlerDigests map[string]*HandlerDigest
	handlers       map[string]MsgHandler
	database       component.Database
	iniFunc        func(string) MsgHandler
}

func NewHandlers(database component.Database) *Handlers {
	return &Handlers{
		handlerDigests: make(map[string]*HandlerDigest),
		handlers:       make(map[string]MsgHandler),
		database:       database,
	}
}

func (h *Handlers) GetHandler(name string, handler1 MsgHandler) MsgHandler {
	if handler, ok := h.handlers[name]; ok {
		return handler
	}
	if handlerDigest, ok := h.handlerDigests[name]; ok {
		handlerBytes, err := h.database.Get(handlerDigest.hash)
		if err != nil {
			return nil
		}
		serialize.Deserialize(handlerBytes, handler1)
		return handler1
	} else {
		h.handlers[name] = h.iniFunc(name)
		h.handlerDigests[name] = &HandlerDigest{
			name: name,
			hash: hashTools.Sha256(serialize.Serialize(h.handlers[name])),
		}
		return h.handlers[name]
	}
}

func (h *Handlers) ToDatabase(name string) bool {
	handler, ok := h.handlers[name]
	if !ok {
		return false
	}
	handlerDigest, ok := h.handlerDigests[name]
	handlerBytes := serialize.Serialize(handler)
	err := h.database.Put(handlerDigest.hash, handlerBytes)
	if err != nil {
		return false
	}
	delete(h.handlers, name)
	return true
}
