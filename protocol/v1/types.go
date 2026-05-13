package v1

import "time"

// Container for methods to message->packet and packet->message
type Protocol struct {
	// Settings
	mode        string
	maxTimeSkew time.Duration

	// Packet payload final creation time
	packetTime time.Time

	// Stages
	rawMessage   string
	inner        innerWireProtocol
	innerPayload []byte
	outer        outerWireProtocol
	outerPayload []byte
}

type outerWireProtocol struct {
	versionID  byte
	timestamp  int64
	nonce      []byte
	ciphertext []byte
}

type innerWireProtocol struct {
	messageLen uint16
	message    []byte
	terminator byte
	padding    []byte
}
