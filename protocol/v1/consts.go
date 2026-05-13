package v1

import (
	"errors"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// State
	encodeMode string = "encoding"
	decodeMode string = "decoding"

	// Single byte version identifier for packets belonging to this protocol version
	VersionID uint8 = 1

	// Time window (both plus and minus this value) that packet timestamps will be considered valid if they are within the window
	DefaultTimeWindow time.Duration = 15 * time.Second

	// Symmetric key byte length
	KeyLength int = chacha20poly1305.KeySize

	terminatorByte byte = 0x00

	// Protocol wire field lengths (variable)
	minMessageLen int = 5
	maxMessageLen int = 800
	minPaddingLen int = 50
	maxPaddingLen int = 150

	// Protocol wire field lengths (fixed fields)
	lenVersionID int = 1
	lenNonce     int = chacha20poly1305.NonceSize
	lenTimestamp int = 8
	lenTag       int = 16

	// Len and terminator field lengths
	lenMsgNxtLen     int = 2
	lenMsgTerminator int = 1

	// Calculated
	minInnerPayloadLen int = lenMsgNxtLen +
		minMessageLen +
		lenMsgTerminator +
		minPaddingLen
	minTotalPacketLen int = lenVersionID +
		lenTimestamp +
		lenNonce +
		minInnerPayloadLen +
		lenTag

	maxInnerPayloadLen int = lenMsgNxtLen +
		maxMessageLen +
		lenMsgTerminator +
		maxPaddingLen
	maxTotalPacketLen int = lenVersionID +
		lenTimestamp +
		lenNonce +
		maxInnerPayloadLen +
		lenTag
)

var (
	ErrProtocolState     = errors.New("invalid protocol state") // Safety catch for calling methods in incorrect order
	ErrInvalidPayload    = errors.New("invalid payload")
	ErrProtocolViolation = errors.New("protocol violation")
	ErrSerialization     = errors.New("serialization failure")
	ErrCryptoFailure     = errors.New("cryptographic failure")
	ErrInternalError     = errors.New("internal error") // Safety catch for almost-certainly internal bugs
)
