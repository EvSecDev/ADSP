package v1

import (
	"time"
)

// Initializes new encoding object with the given text message.
func NewEncoder(message string) (protocol *Protocol, err error) {
	protocol = &Protocol{
		mode: encodeMode,
		outer: outerWireProtocol{
			versionID: VersionID,
			timestamp: time.Now().UnixMilli(),
		},
	}
	err = protocol.setMessage(message)
	return
}

// Initializes new decoding object with the given transport payload (packet)
// Discards any packets with a timestamp outside the validityWindow
func NewDecoder(packet []byte, validityWindow time.Duration) (protocol *Protocol, err error) {
	protocol = &Protocol{
		mode:        decodeMode,
		packetTime:  time.Now(),
		maxTimeSkew: validityWindow,
		outer: outerWireProtocol{
			versionID: VersionID,
		},
	}
	err = protocol.setPacketPayload(packet)
	return
}
