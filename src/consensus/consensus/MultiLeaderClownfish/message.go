package dag

type TYPE int

type Message struct {
	From       int
	InstanceId string
	MsgBytes   []byte
}

func newMessage(from int, insid string, msgBytes []byte) *Message {
	return &Message{
		From:       from,
		InstanceId: insid,
		MsgBytes:   msgBytes,
	}
}

type MessageTo struct {
	Msg *Message
	To  int
}

func newMessageTo(msg *Message, to int) *MessageTo {
	return &MessageTo{
		Msg: msg,
		To:  to,
	}
}
