package v1

import (
	"adsp/internal"
	"bytes"
	"reflect"
	"strconv"
	"testing"
)

func TestSerializeInner(t *testing.T) {
	tests := []struct {
		name           string
		protocol       Protocol
		expectError    string
		expectProtocol Protocol
	}{
		{
			name: "basic text",
			protocol: Protocol{
				mode:       encodeMode,
				rawMessage: "hello",
			},
			expectProtocol: Protocol{
				mode:       encodeMode,
				rawMessage: "",
				inner: innerWireProtocol{
					messageLen: 5,
					message:    []byte("hello"),
					terminator: terminatorByte,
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
			name: "no message",
			protocol: Protocol{
				mode: encodeMode,
			},
			expectError: ErrProtocolState.Error() + ": missing validated message: must call SetMessage() first",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.protocol.SerializeInner()
			matches, err := internal.MatchErrorString(err, tt.expectError)
			if err != nil {
				t.Fatalf("%v", err)
			} else if matches {
				return
			}

			if len(tt.protocol.inner.padding) > maxPaddingLen {
				t.Fatalf("created padding is too long (%d), must not be more than %d bytes",
					len(tt.protocol.inner.padding), maxPaddingLen)
			}
			if len(tt.protocol.inner.padding) < minPaddingLen {
				t.Fatalf("created padding is too short (%d), must not be more than %d bytes",
					len(tt.protocol.inner.padding), minPaddingLen)
			}

			// Padding is random, manually pass through
			tt.expectProtocol.inner.padding = tt.protocol.inner.padding

			// Serialized data is validated through fields, raw serialized data should be present, but content is not checked
			if len(tt.protocol.innerPayload) < minMessageLen {
				t.Fatalf("serialized payload was expected, but got nothing")
			}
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

func TestDeserializeInner(t *testing.T) {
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
	mockPadding := mockIn.inner.padding

	// Make copies so test can corrupt them independently

	terminatorTestInput := make([]byte, len(mockValidInput))
	copy(terminatorTestInput, mockValidInput)

	earlyEOFTestInput := make([]byte, len(mockValidInput))
	copy(earlyEOFTestInput, mockValidInput)

	corruptedLenTestInput := make([]byte, len(mockValidInput))
	copy(corruptedLenTestInput, mockValidInput)

	paddingShortTestInput := make([]byte, len(mockValidInput))
	copy(paddingShortTestInput, mockValidInput)

	paddingLongTestInput := make([]byte, len(mockValidInput))
	copy(paddingLongTestInput, mockValidInput)

	tests := []struct {
		name           string
		protocol       Protocol
		expectError    string
		expectProtocol Protocol
	}{
		{
			name: "basic text",
			protocol: Protocol{
				mode:         decodeMode,
				innerPayload: mockValidInput,
			},
			expectProtocol: Protocol{
				mode:       decodeMode,
				rawMessage: "hello world",
				inner: innerWireProtocol{
					messageLen: 11,
					message:    []byte("hello world"),
					terminator: terminatorByte,
					padding:    mockPadding,
				},
			},
		},
		{
			name: "invalid mode",
			protocol: Protocol{
				mode: encodeMode,
			},
			expectError: "function not applicable to " + encodeMode + " mode",
		},
		{
			name: "no payload",
			protocol: Protocol{
				mode: decodeMode,
			},
			expectError: ErrProtocolState.Error() + ": missing decrypted inner payload: must call Decrypt() first",
		},
		{
			name: "payload too short",
			protocol: Protocol{
				mode:         decodeMode,
				innerPayload: bytes.Repeat([]byte("f"), minInnerPayloadLen/2),
			},
			expectError: ErrProtocolViolation.Error() + ": invalid payload length " + strconv.Itoa(minInnerPayloadLen/2) + ": must be minimum length of",
		},
		{
			name: "missing message terminator",
			protocol: Protocol{
				mode:         decodeMode,
				innerPayload: append(terminatorTestInput[:1], bytes.ReplaceAll(terminatorTestInput[1:], []byte{0x00}, []byte{0x20})...),
			},
			expectError: ErrProtocolViolation.Error() + ": expected null message terminator, got 0x20",
		},
		{
			name: "corrupted message",
			protocol: Protocol{
				mode:         decodeMode,
				innerPayload: bytes.Replace(earlyEOFTestInput, []byte{0x00}, []byte{0x01}, 1),
			},
			expectError: ErrSerialization.Error() + ": Message: unexpected EOF",
		},
		{
			name: "corrupted message len",
			protocol: Protocol{
				mode:         decodeMode,
				innerPayload: bytes.Replace(paddingShortTestInput, []byte{0x00, 0x0b}, []byte{0x09, 0x0b}, 1),
			},
			expectError: ErrProtocolViolation.Error() + ": message len field indicates invalid message length " + strconv.Itoa(2315) + " (must indicate below",
		},
		{
			name: "padding length too short",
			protocol: Protocol{
				mode:         decodeMode,
				innerPayload: append(paddingShortTestInput[:len(paddingShortTestInput)-len(mockIn.inner.padding)], bytes.Repeat([]byte("s"), minPaddingLen-1)...),
			},
			expectError: ErrProtocolViolation.Error() + ": invalid padding length " + strconv.Itoa(minPaddingLen-1) + ": must be at least " + strconv.Itoa(minPaddingLen) + " byte(s)",
		},
		{
			name: "padding length too long",
			protocol: Protocol{
				mode:         decodeMode,
				innerPayload: append(paddingLongTestInput, bytes.Repeat([]byte("e"), maxPaddingLen-len(mockIn.inner.padding)+1)...),
			},
			expectError: ErrProtocolViolation.Error() + ": invalid padding length " + strconv.Itoa(maxPaddingLen+1) + ": must not be more than " + strconv.Itoa(maxPaddingLen) + " byte(s)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.protocol.DeserializeInner()
			matches, err := internal.MatchErrorString(err, tt.expectError)
			if err != nil {
				t.Fatalf("%v", err)
			} else if matches {
				return
			}

			// Input protocol should have mutated
			currentState := tt.protocol
			expectedState := tt.expectProtocol

			if !reflect.DeepEqual(currentState, expectedState) {
				t.Fatalf("mismatched final protocol state:\nGot:      %+v\nExpected: %+v\n", currentState, expectedState)
			}
		})
	}
}
