package v1

import "fmt"

// Retrieves final ready-to-send byte slice from protocol object.
func (protocol *Protocol) GetPacketPayload() (payload []byte, err error) {
	if protocol.mode != encodeMode {
		err = fmt.Errorf("%w: function not applicable to %s mode",
			ErrProtocolState, protocol.mode)
		return
	}
	if len(protocol.outerPayload) == 0 {
		err = fmt.Errorf("%w: no packet available", ErrProtocolState)
		return
	}

	// Deep copy so caller owns the data
	payload = make([]byte, len(protocol.outerPayload))
	copy(payload, protocol.outerPayload)
	return
}

// Loads a raw transport payload into protocol object for handling.
func (protocol *Protocol) setPacketPayload(payload []byte) (err error) {
	if protocol.mode != decodeMode {
		err = fmt.Errorf("%w: function not applicable to %s mode",
			ErrProtocolState, protocol.mode)
		return
	}
	if len(protocol.outerPayload) != 0 {
		err = fmt.Errorf("%w: packet payload is already loaded (setPacketPayload was already called)", ErrProtocolState)
		return
	}

	// Deep copy so we own the data
	protocol.outerPayload = make([]byte, len(payload))
	copy(protocol.outerPayload, payload)
	return
}
