package v1

import (
	"adsp/internal"
	"bytes"
	"reflect"
	"strconv"
	"testing"
	"time"
)

func TestEncrypt(t *testing.T) {
	// Mock serialized data
	mockIn := Protocol{
		mode:       encodeMode,
		rawMessage: "hello world",
	}
	err := mockIn.SerializeInner()
	if err != nil {
		t.Fatalf("failed mocking input serialized data: %v", err)
	}
	mockValidInput := mockIn.innerPayload

	// Mock encryption key
	mockKey := bytes.Repeat([]byte("a"), KeyLength)

	invalidKeyTest := make([]byte, len(mockKey))
	copy(invalidKeyTest, mockKey)

	tests := []struct {
		name           string
		protocol       Protocol
		encryptionKey  []byte
		expectError    string
		expectProtocol Protocol
	}{
		{
			name: "basic",
			protocol: Protocol{
				mode:         encodeMode,
				innerPayload: mockValidInput,
			},
			encryptionKey: mockKey,
			expectProtocol: Protocol{
				mode:  encodeMode,
				outer: outerWireProtocol{
					// Pass through - should be present
				},
			},
		},
		{
			name: "invalid mode",
			protocol: Protocol{
				mode: decodeMode,
			},
			expectError: "function not applicable to " + decodeMode + " mode",
		},
		{
			name: "no payload bytes",
			protocol: Protocol{
				mode: encodeMode,
			},
			expectError: ErrProtocolState.Error() + ": missing serialized inner payload: must call SerializeInner() first",
		},
		{
			name: "invalid key size",
			protocol: Protocol{
				mode:         encodeMode,
				innerPayload: mockValidInput,
			},
			encryptionKey: append(invalidKeyTest, 0x02),
			expectError:   ErrCryptoFailure.Error() + ": invalid key size " + strconv.Itoa(KeyLength+1) + ": must be " + strconv.Itoa(KeyLength) + " byte(s)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.protocol.Encrypt(tt.encryptionKey)
			matches, err := internal.MatchErrorString(err, tt.expectError)
			if err != nil {
				t.Fatalf("%v", err)
			} else if matches {
				return
			}

			if len(tt.protocol.outer.nonce) == 0 {
				t.Fatalf("no nonce produced by encryption")
			}
			if len(tt.protocol.outer.ciphertext) == 0 {
				t.Fatalf("no ciphertext produced by encryption")
			}

			// Nonce and cipher text are not known ahead of time, pass through
			tt.expectProtocol.outer.nonce = tt.protocol.outer.nonce
			tt.expectProtocol.outer.ciphertext = tt.protocol.outer.ciphertext

			// Input protocol should have mutated
			currentState := tt.protocol
			expectedState := tt.expectProtocol

			if !reflect.DeepEqual(currentState, expectedState) {
				t.Fatalf("mismatched final protocol state:\nGot:      %+v\nExpected: %+v\n", currentState, expectedState)
			}
		})
	}
}

func TestDecrypt(t *testing.T) {
	// Mock test time
	mockTime := time.Now()

	// Mock encryption key
	mockKey := bytes.Repeat([]byte("a"), KeyLength)

	// Mock serialized data
	mockIn := Protocol{
		mode:       encodeMode,
		packetTime: mockTime.Add(2 * time.Second),
		outer: outerWireProtocol{
			timestamp: mockTime.UnixMilli(),
			versionID: VersionID,
		},
		rawMessage: "hello world",
	}
	err := mockIn.SerializeInner()
	if err != nil {
		t.Fatalf("failed mocking input serialized data: %v", err)
	}
	err = mockIn.Encrypt(mockKey)
	if err != nil {
		t.Fatalf("failed mocking input encrypted data: %v", err)
	}
	mockValidInput := mockIn.outer.ciphertext
	mockValidNonce := mockIn.outer.nonce

	invalidKeyTest := make([]byte, len(mockKey))
	copy(invalidKeyTest, mockKey)

	tests := []struct {
		name           string
		protocol       Protocol
		encryptionKey  []byte
		expectError    string
		expectProtocol Protocol
	}{
		{
			name: "basic",
			protocol: Protocol{
				mode: decodeMode,
				outer: outerWireProtocol{
					versionID:  VersionID,
					timestamp:  mockTime.UnixMilli(),
					nonce:      mockValidNonce,
					ciphertext: mockValidInput,
				},
			},
			encryptionKey: mockKey,
			expectProtocol: Protocol{
				mode: decodeMode,
				outer: outerWireProtocol{
					versionID: VersionID,
					timestamp: mockTime.UnixMilli(),
				},
			},
		},
		{
			name: "wrong key",
			protocol: Protocol{
				mode: decodeMode,
				outer: outerWireProtocol{
					versionID:  VersionID,
					timestamp:  mockTime.UnixMilli(),
					nonce:      mockValidNonce,
					ciphertext: mockValidNonce,
				},
			},
			encryptionKey: bytes.Repeat([]byte("b"), KeyLength),
			expectError:   ErrProtocolViolation.Error() + ": failed decryption of cipher text",
		},
		{
			name: "wrong embedded timestamp",
			protocol: Protocol{
				mode: decodeMode,
				outer: outerWireProtocol{
					versionID:  VersionID,
					timestamp:  time.Now().UnixMilli(),
					nonce:      mockValidNonce,
					ciphertext: mockValidNonce,
				},
			},
			encryptionKey: mockKey,
			expectError:   ErrProtocolViolation.Error() + ": failed decryption of cipher text",
		},
		{
			name: "invalid mode",
			protocol: Protocol{
				mode: encodeMode,
			},
			expectError: "function not applicable to " + encodeMode + " mode",
		},
		{
			name: "no payload bytes",
			protocol: Protocol{
				mode: decodeMode,
			},
			expectError: ErrProtocolState.Error() + ": missing outer ciphertext: must call DeserializeOuter() first",
		},
		{
			name: "invalid key size",
			protocol: Protocol{
				mode: decodeMode,
				outer: outerWireProtocol{
					versionID:  VersionID,
					timestamp:  mockTime.UnixMilli(),
					nonce:      mockValidNonce,
					ciphertext: mockValidNonce,
				},
			},
			encryptionKey: append(invalidKeyTest, 0x02),
			expectError:   ErrCryptoFailure.Error() + ": invalid key size " + strconv.Itoa(KeyLength+1) + ": must be " + strconv.Itoa(KeyLength) + " byte(s)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.protocol.Decrypt(tt.encryptionKey)
			matches, err := internal.MatchErrorString(err, tt.expectError)
			if err != nil {
				t.Fatalf("%v", err)
			} else if matches {
				return
			}

			if len(tt.protocol.innerPayload) == 0 {
				t.Fatalf("decrypt did not produce clear text inner payload bytes")
			}

			// Inner payload bytes are pass through
			tt.expectProtocol.innerPayload = tt.protocol.innerPayload

			// Input protocol should have mutated
			currentState := tt.protocol
			expectedState := tt.expectProtocol

			if !reflect.DeepEqual(currentState, expectedState) {
				t.Fatalf("mismatched final protocol state:\nGot:      %+v\nExpected: %+v\n", currentState, expectedState)
			}
		})
	}
}
