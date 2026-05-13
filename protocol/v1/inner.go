package v1

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
)

// Serializes the raw text message into the inner wire protocol format and raw bytes
func (protocol *Protocol) SerializeInner() (err error) {
	if protocol.mode != encodeMode {
		err = fmt.Errorf("%w: function not applicable to %s mode",
			ErrProtocolState, protocol.mode)
		return
	}
	if protocol.rawMessage == "" {
		err = fmt.Errorf("%w: missing validated message: must call SetMessage() first", ErrProtocolState)
		return
	}
	// Either creation succeeds or it errors, either way, remove it from the current state
	defer func() {
		protocol.rawMessage = ""
	}()

	// Set fields as lower level types
	protocol.inner.messageLen = uint16(len(protocol.rawMessage))
	protocol.inner.message = []byte(protocol.rawMessage)
	protocol.inner.terminator = terminatorByte
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxPaddingLen-minPaddingLen+1)))
	if err != nil {
		err = fmt.Errorf("%w: failed generating random padding length: %w",
			ErrCryptoFailure, err)
		return
	}
	randomPaddingLen := int(n.Int64()) + minPaddingLen
	protocol.inner.padding = make([]byte, randomPaddingLen)
	_, err = rand.Read(protocol.inner.padding)
	if err != nil {
		err = fmt.Errorf("%w: failed to populate padding with random data: %w", ErrCryptoFailure, err)
		return
	}

	// Serialize to byte slice
	var buf bytes.Buffer

	// NXTLEN
	err = binary.Write(&buf, binary.BigEndian, protocol.inner.messageLen)
	if err != nil {
		err = fmt.Errorf("%w: Message length: %w", ErrSerialization, err)
		return
	}

	// Message
	_, err = buf.Write(protocol.inner.message)
	if err != nil {
		err = fmt.Errorf("%w: Message: %w", ErrSerialization, err)
		return
	}

	// Terminator
	err = buf.WriteByte(protocol.inner.terminator)
	if err != nil {
		err = fmt.Errorf("%w: Message terminator: %w", ErrSerialization, err)
		return
	}

	// Padding
	_, err = buf.Write(protocol.inner.padding)
	if err != nil {
		err = fmt.Errorf("%w: Padding: %w", ErrSerialization, err)
		return
	}

	protocol.innerPayload = buf.Bytes()
	return
}

// Deserializes the decrypted inner protocol raw bytes into formatted wire protocol and raw text message
func (protocol *Protocol) DeserializeInner() (err error) {
	if protocol.mode != decodeMode {
		err = fmt.Errorf("%w: function not applicable to %s mode",
			ErrProtocolState, protocol.mode)
		return
	}
	if len(protocol.innerPayload) == 0 {
		err = fmt.Errorf("%w: missing decrypted inner payload: must call Decrypt() first", ErrProtocolState)
		return
	}
	// Either extraction succeeds or it errors, either way, remove it from the current state
	defer func() {
		protocol.innerPayload = nil
	}()

	// Immediately reject invalid length
	if len(protocol.innerPayload) < minInnerPayloadLen {
		err = fmt.Errorf("%w: invalid payload length %d: must be minimum length of %d",
			ErrProtocolViolation, len(protocol.innerPayload), minInnerPayloadLen)
		return
	}

	buf := bytes.NewReader(protocol.innerPayload)

	// NXTLEN
	var messageLen uint16
	err = binary.Read(buf, binary.BigEndian, &messageLen)
	if err != nil {
		err = fmt.Errorf("%w: Message length: %w", ErrSerialization, err)
		return
	}
	if messageLen > uint16(maxMessageLen) {
		err = fmt.Errorf("%w: message len field indicates invalid message length %d (must indicate below %d byte(s))",
			ErrProtocolViolation, messageLen, maxMessageLen)
		return
	}
	protocol.inner.messageLen = messageLen

	// Message
	protocol.inner.message = make([]byte, protocol.inner.messageLen)
	_, err = io.ReadFull(buf, protocol.inner.message)
	if err != nil {
		err = fmt.Errorf("%w: Message: %w", ErrSerialization, err)
		return
	}

	// Terminator
	term, err := buf.ReadByte()
	if err != nil {
		err = fmt.Errorf("%w: failed to read message terminator: %w", ErrSerialization, err)
		return
	}
	if term != terminatorByte {
		err = fmt.Errorf("%w: expected null message terminator, got 0x%02X", ErrProtocolViolation, term)
		return
	}
	protocol.inner.terminator = term

	// Padding - Extracting fully anyway to ensure full protocol compliance
	paddingLength := buf.Len() // Length should be all left over bytes in the reader
	if paddingLength < minPaddingLen {
		err = fmt.Errorf("%w: invalid padding length %d: must be at least %d byte(s)",
			ErrProtocolViolation, paddingLength, minPaddingLen)
		return
	}
	if paddingLength > maxPaddingLen {
		err = fmt.Errorf("%w: invalid padding length %d: must not be more than %d byte(s)",
			ErrProtocolViolation, paddingLength, maxPaddingLen)
		return
	}
	protocol.inner.padding = make([]byte, paddingLength)
	_, err = io.ReadFull(buf, protocol.inner.padding)
	if err != nil {
		err = fmt.Errorf("%w: Padding: %w", ErrSerialization, err)
		return
	}

	// Sanity check all bytes are consumed
	if buf.Len() != 0 {
		err = fmt.Errorf("%w: trailing bytes in payload", ErrProtocolViolation)
		return
	}

	// Set the extracted message
	protocol.rawMessage = string(protocol.inner.message)
	return
}
