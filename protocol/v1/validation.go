package v1

import (
	"fmt"
)

// Takes a text message and validates its contents.
// Saves the validated string to the protocol builder object.
func (protocol *Protocol) setMessage(message string) (err error) {
	if protocol.mode != encodeMode {
		err = fmt.Errorf("%w: function not applicable to %s mode",
			ErrProtocolState, protocol.mode)
		return
	}
	if message == "" {
		err = fmt.Errorf("%w: provided message is empty", ErrProtocolState)
		return
	}

	// Validate content characters
	err = validateMessageContent(message)
	if err != nil {
		err = fmt.Errorf("%w: %w", ErrInvalidPayload, err)
		return
	}

	// Validate Length
	err = validateMessageLength(message)
	if err != nil {
		err = fmt.Errorf("%w: %w", ErrInvalidPayload, err)
		return
	}

	protocol.rawMessage = message
	return
}

// Takes current protocol raw message and validates it returning the clean message.
func (protocol *Protocol) GetMessage() (message string, err error) {
	if protocol.mode != decodeMode {
		err = fmt.Errorf("%w: function not applicable to %s mode",
			ErrProtocolState, protocol.mode)
		return
	}
	if protocol.rawMessage == "" {
		err = fmt.Errorf("%w: message is empty", ErrProtocolState)
		return
	}

	// Either validation succeeds or it errors, either way, remove it from the current state
	defer func() { protocol.rawMessage = "" }()

	// Validate content characters
	err = validateMessageContent(protocol.rawMessage)
	if err != nil {
		err = fmt.Errorf("%w: %w", ErrProtocolViolation, err)
		return
	}

	// Validate Length
	err = validateMessageLength(protocol.rawMessage)
	if err != nil {
		err = fmt.Errorf("%w: %w", ErrProtocolViolation, err)
		return
	}

	message = protocol.rawMessage
	return
}

// Validates message content matches required character set
func validateMessageContent(message string) (err error) {
	for i := 0; i < len(message); i++ {
		if message[i] < 0x20 {
			err = fmt.Errorf("message must not contain non-printable ASCII characters (below 0x20)")
			return
		}
		if message[i] > 0x7E {
			err = fmt.Errorf("message must not contain non-printable ASCII characters (above 0x7E)")
			return
		}
	}
	return
}

// Validates message length
func validateMessageLength(message string) (err error) {
	if len(message) < minMessageLen {
		err = fmt.Errorf("message must be at least %d byte(s) (current size: %d)",
			minMessageLen, len(message))
		return
	}
	if len(message) > maxMessageLen {
		err = fmt.Errorf("message must be less than or equal to %d byte(s) (current size: %d)",
			maxMessageLen, len(message))
		return
	}
	return
}
