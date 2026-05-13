package v1

import (
	"adsp/protocol/shared/replay"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

// Serializes the protocol fields and encrypted inner to wire bytes.
func (protocol *Protocol) SerializeOuter() (err error) {
	if protocol.mode != encodeMode {
		err = fmt.Errorf("%w: function not applicable to %s mode",
			ErrProtocolState, protocol.mode)
		return
	}
	if len(protocol.outer.ciphertext) == 0 {
		err = fmt.Errorf("%w: missing ciphertext: must call Encrypt() first", ErrProtocolState)
		return
	}
	// Either creation succeeds or it errors, either way, remove it from the current state
	defer func() {
		protocol.outer.nonce = nil
		protocol.outer.ciphertext = nil
	}()

	// Ensure required fields are already set (sanity check)
	if len(protocol.outer.nonce) == 0 {
		err = fmt.Errorf("%w: outer nonce was not set", ErrInternalError)
		return
	} else if protocol.outer.timestamp == 0 {
		err = fmt.Errorf("%w: outer timestamp was not set", ErrInternalError)
		return
	} else if protocol.outer.versionID == 0 {
		err = fmt.Errorf("%w: outer version ID was not set", ErrInternalError)
		return
	}

	// Serialize to byte slice
	var buf bytes.Buffer

	// Version
	err = buf.WriteByte(protocol.outer.versionID)
	if err != nil {
		err = fmt.Errorf("%w: VersionID: %w", ErrSerialization, err)
		return
	}

	// Timestamp
	err = binary.Write(&buf, binary.BigEndian, protocol.outer.timestamp)
	if err != nil {
		err = fmt.Errorf("%w: Timestamp: %w", ErrSerialization, err)
		return
	}

	// Nonce
	_, err = buf.Write(protocol.outer.nonce)
	if err != nil {
		err = fmt.Errorf("%w: Nonce: %w", ErrSerialization, err)
		return
	}

	// Encrypted Inner
	_, err = buf.Write(protocol.outer.ciphertext)
	if err != nil {
		err = fmt.Errorf("%w: Message: %w", ErrSerialization, err)
		return
	}

	protocol.outerPayload = buf.Bytes()
	return
}

// Deserializes raw wire bytes into raw outer payload fields.
func (protocol *Protocol) DeserializeOuter() (err error) {
	if protocol.mode != decodeMode {
		err = fmt.Errorf("%w: function not applicable to %s mode",
			ErrProtocolState, protocol.mode)
		return
	}
	if len(protocol.outerPayload) == 0 {
		err = fmt.Errorf("%w: missing raw outer payload: must call SetPacketPayload() first", ErrProtocolState)
		return
	}
	// Either creation succeeds or it errors, either way, remove it from the current state
	defer func() {
		protocol.outerPayload = nil
	}()

	// Immediately reject invalid length
	if len(protocol.outerPayload) < minTotalPacketLen {
		err = fmt.Errorf("%w: invalid packet length %d: must be minimum length of %d",
			ErrProtocolViolation, len(protocol.outerPayload), minTotalPacketLen)
		return
	}

	buf := bytes.NewReader(protocol.outerPayload)

	// Version
	version, err := buf.ReadByte()
	if err != nil {
		err = fmt.Errorf("%w: failed to read version: %w", ErrSerialization, err)
		return
	}
	if version != protocol.outer.versionID {
		err = fmt.Errorf("%w: expected version field to be %d, got %d",
			ErrProtocolViolation, protocol.outer.versionID, version)
		return
	}

	// Timestamp
	err = binary.Read(buf, binary.BigEndian, &protocol.outer.timestamp)
	if err != nil {
		err = fmt.Errorf("%w: Timestamp: %w", ErrSerialization, err)
		return
	}

	// Immediately reject out of window timestamps
	err = replay.CheckTimeWindow(protocol.outer.timestamp, protocol.packetTime, protocol.maxTimeSkew)
	if err != nil {
		err = fmt.Errorf("%w: %w", ErrProtocolViolation, err)
		return
	}

	// Nonce
	protocol.outer.nonce = make([]byte, lenNonce)
	_, err = io.ReadFull(buf, protocol.outer.nonce)
	if err != nil {
		err = fmt.Errorf("%w: Nonce: %w", ErrSerialization, err)
		return
	}

	// Encrypted Inner
	ciphertextLen := buf.Len() // Length should be all left over bytes in the reader
	// Minimum length checked above and is inclusive of minimum ciphertext length

	if ciphertextLen > maxInnerPayloadLen+lenTag {
		err = fmt.Errorf("%w: invalid cipher text length %d: must not be greater than %d byte(s)",
			ErrProtocolViolation, ciphertextLen, maxInnerPayloadLen+lenTag)
		return
	}
	protocol.outer.ciphertext = make([]byte, ciphertextLen)
	_, err = io.ReadFull(buf, protocol.outer.ciphertext)
	if err != nil {
		err = fmt.Errorf("%w: Ciphertext: %w", ErrSerialization, err)
		return
	}

	// Sanity check all bytes are consumed
	if buf.Len() != 0 {
		err = fmt.Errorf("%w: trailing bytes in packet", ErrProtocolViolation)
		return
	}

	// Reject any duplicate packets within the valid time window
	err = replay.CheckDuplicatePacket(version, protocol.outer.timestamp, protocol.outer.nonce, protocol.outer.ciphertext)
	if err != nil {
		err = fmt.Errorf("%w: %w", ErrProtocolViolation, err)
		return
	}
	return
}
