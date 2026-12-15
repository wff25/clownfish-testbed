package component

import "time"

type DirectPayloadObserver interface {
	BroadcastStarted(protocol, vertex string, view, proposer int, leader bool, at time.Time)
	VertexSerialized(vertex string, hash []byte, serializedBytes, payloadBytes int)
	GraphCommitted(vertex string, hash []byte, view, proposer int, at time.Time)
}
