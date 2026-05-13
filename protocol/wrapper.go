package protocol

import (
	"fmt"
	"time"
)

// Wrapper around creating a packet from a text message
func Create(message string, encryptionKey []byte, versionID uint8) (payload []byte, err error) {
	encoder, err := newEncoder(versionID, message)
	if err != nil {
		err = fmt.Errorf("encoder: %w", err)
		return
	}
	err = encoder.SerializeInner()
	if err != nil {
		err = fmt.Errorf("inner: %w", err)
		return
	}
	err = encoder.Encrypt(encryptionKey)
	if err != nil {
		err = fmt.Errorf("encrypt: %w", err)
		return
	}
	err = encoder.SerializeOuter()
	if err != nil {
		err = fmt.Errorf("outer: %w", err)
		return
	}
	payload, err = encoder.GetPacketPayload()
	if err != nil {
		err = fmt.Errorf("packet: %w", err)
		return
	}
	return
}

// Wrapper around extracting a text message from a packet
func Extract(payload []byte, encryptionKey []byte, validityWindow time.Duration) (message string, err error) {
	// Peak first byte for protocol version
	if len(payload) == 0 {
		err = fmt.Errorf("cannot extract message from empty payload")
		return
	}
	versionID := payload[0]

	decoder, err := newDecoder(versionID, payload, validityWindow)
	if err != nil {
		err = fmt.Errorf("decoder: %w", err)
		return
	}
	err = decoder.DeserializeOuter()
	if err != nil {
		err = fmt.Errorf("outer: %w", err)
		return
	}
	err = decoder.Decrypt(encryptionKey)
	if err != nil {
		err = fmt.Errorf("decrypt: %w", err)
		return
	}
	err = decoder.DeserializeInner()
	if err != nil {
		err = fmt.Errorf("inner: %w", err)
		return
	}
	message, err = decoder.GetMessage()
	if err != nil {
		err = fmt.Errorf("message: %w", err)
		return
	}
	return
}
