package v1

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// Uses provided key to encrypt the serialized inner payload to cipher text
func (protocol *Protocol) Encrypt(key []byte) (err error) {
	if protocol.mode != encodeMode {
		err = fmt.Errorf("%w: function not applicable to %s mode",
			ErrProtocolState, protocol.mode)
		return
	}
	if len(protocol.innerPayload) == 0 {
		err = fmt.Errorf("%w: missing serialized inner payload: must call SerializeInner() first", ErrProtocolState)
		return
	}
	// Either creation succeeds or it errors, either way, remove it from the current state
	defer func() {
		protocol.innerPayload = nil
	}()

	if len(key) != KeyLength {
		err = fmt.Errorf("%w: invalid key size %d: must be %d byte(s)", ErrCryptoFailure, len(key), KeyLength)
		return
	}

	protocol.outer.nonce = make([]byte, lenNonce)
	_, err = rand.Read(protocol.outer.nonce)
	if err != nil {
		err = fmt.Errorf("%w: failed to populate nonce with random data: %w", ErrCryptoFailure, err)
		return
	}

	// Create Cipher from key
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		err = fmt.Errorf("%w: failed creation of AEAD: %w", ErrCryptoFailure, err)
		return
	}

	// Authenticate this version and time
	aad := createAADBytes(protocol.outer.versionID, protocol.outer.timestamp)

	// Encrypt message
	protocol.outer.ciphertext = aead.Seal(nil, protocol.outer.nonce, protocol.innerPayload, aad)
	return
}

// Uses provided key to decrypt outer payload ciphertext into raw inner payload
func (protocol *Protocol) Decrypt(key []byte) (err error) {
	if protocol.mode != decodeMode {
		err = fmt.Errorf("%w: function not applicable to %s mode",
			ErrProtocolState, protocol.mode)
		return
	}
	if len(protocol.outer.ciphertext) == 0 {
		err = fmt.Errorf("%w: missing outer ciphertext: must call DeserializeOuter() first", ErrProtocolState)
		return
	}
	// Either creation succeeds or it errors, either way, remove it from the current state
	defer func() {
		protocol.outer.nonce = nil
		protocol.outer.ciphertext = nil
	}()

	if len(key) != KeyLength {
		err = fmt.Errorf("%w: invalid key size %d: must be %d byte(s)", ErrCryptoFailure, len(key), KeyLength)
		return
	}

	// Create Cipher from key
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		err = fmt.Errorf("%w: failed creation of AEAD: %w", ErrCryptoFailure, err)
		return
	}

	// Authenticate this version and time
	aad := createAADBytes(protocol.outer.versionID, protocol.outer.timestamp)

	// Decrypt message
	protocol.innerPayload, err = aead.Open(nil, protocol.outer.nonce, protocol.outer.ciphertext, aad)
	if err != nil {
		err = fmt.Errorf("%w: failed decryption of cipher text: %w", ErrProtocolViolation, err)
		return
	}
	return
}

// Creates additional data byte slice for encrypt/decrypt functions
func createAADBytes(versionID uint8, timestamp int64) (aad []byte) {
	aad = make([]byte, lenVersionID+lenTimestamp)
	aad[0] = versionID
	binary.BigEndian.PutUint64(aad[1:], uint64(timestamp))
	return
}
