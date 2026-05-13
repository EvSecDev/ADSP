package protocol

import (
	v1 "adsp/protocol/v1"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
)

// Encoding-only abstraction over the protocol type inside each protocol version directory (i.e. protocol/v1 - type Protocol struct)
type Encoder interface {
	SerializeInner() (err error)
	Encrypt(key []byte) (err error)
	SerializeOuter() (err error)
	GetPacketPayload() (payload []byte, err error)
	DumpState(outputDestination io.Writer) (err error)
}

// Decoding-only abstraction over the protocol type inside each protocol version directory (i.e. protocol/v1 - type Protocol struct)
type Decoder interface {
	DeserializeOuter() error
	Decrypt([]byte) error
	DeserializeInner() error
	GetMessage() (string, error)
	DumpState(outputDestination io.Writer) (err error)
}

type encoderFactory func(message string) (codec Encoder, err error)
type decoderFactory func(payload []byte, validityWindow time.Duration) (codec Decoder, err error)

var (
	mu              sync.RWMutex
	encoderRegistry = map[byte]encoderFactory{}
	decoderRegistry = map[byte]decoderFactory{}
)

// Gather versions and their new functions
func init() {
	registerEncoder(v1.VersionID, func(message string) (codec Encoder, err error) {
		return v1.NewEncoder(message)
	})
	registerDecoder(v1.VersionID, func(payload []byte, validityWindow time.Duration) (codec Decoder, err error) {
		return v1.NewDecoder(payload, validityWindow)
	})
}

func registerEncoder(version byte, factory encoderFactory) {
	_, exists := encoderRegistry[version]
	if exists {
		// No-op - first registration wins
		return
	}
	encoderRegistry[version] = factory
}
func registerDecoder(version byte, factory decoderFactory) {
	_, exists := decoderRegistry[version]
	if exists {
		// No-op - first registration wins
		return
	}
	decoderRegistry[version] = factory
}

func newEncoder(version byte, message string) (codec Encoder, err error) {
	mu.RLock()
	factory, ok := encoderRegistry[version]
	mu.RUnlock()

	if !ok {
		err = fmt.Errorf("unsupported protocol version: %d", version)
		return
	}

	return factory(message)
}
func newDecoder(version byte, payload []byte, validityWindow time.Duration) (codec Decoder, err error) {
	mu.RLock()
	factory, ok := decoderRegistry[version]
	mu.RUnlock()

	if !ok {
		err = fmt.Errorf("unsupported protocol version: %d", version)
		return
	}

	return factory(payload, validityWindow)
}

// Get a list of all available (registered) version IDs
func ShowRegisteredVersions() (ids []uint8) {
	mu.RLock()
	for version := range decoderRegistry {
		ids = append(ids, version)
	}
	mu.RUnlock()
	slices.Sort(ids)
	return
}
