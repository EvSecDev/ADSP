package v1

import (
	"adsp/internal"
	"reflect"
	"strings"
	"testing"
)

func TestSetMessage(t *testing.T) {
	// Quick happy path test for encoder entry func
	_, err := NewEncoder("initial test")
	if err != nil {
		t.Fatalf("encoder new() function failed happy path: %v", err)
	}

	tests := []struct {
		name           string
		protocol       *Protocol
		inputMessage   string
		expectError    string
		expectProtocol *Protocol
	}{
		{
			name: "basic text",
			protocol: &Protocol{
				mode: encodeMode,
			},
			inputMessage: "hello",
			expectProtocol: &Protocol{
				mode:       encodeMode,
				rawMessage: "hello",
			},
		},
		{
			name: "invalid mode",
			protocol: &Protocol{
				mode: decodeMode,
			},
			expectError: "function not applicable to " + decodeMode + " mode",
		},
		{
			name: "no message",
			protocol: &Protocol{
				mode: encodeMode,
			},
			expectError: ErrProtocolState.Error() + ": provided message is empty",
		},
		{
			name: "message too long",
			protocol: &Protocol{
				mode: encodeMode,
			},
			inputMessage: strings.Repeat("hello world", maxMessageLen/10),
			expectError:  ErrInvalidPayload.Error() + ": message must be less than or equal to",
		},
		{
			name: "message too short",
			protocol: &Protocol{
				mode: encodeMode,
			},
			inputMessage: "hi",
			expectError:  ErrInvalidPayload.Error() + ": message must be at least",
		},
		{
			name: "message with invalid characters 1",
			protocol: &Protocol{
				mode: encodeMode,
			},
			inputMessage: string([]byte{0x12, 0x01, 0x00, 0x19, 0x54, 0x11}),
			expectError:  ErrInvalidPayload.Error() + ": message must not contain non-printable ASCII characters (below 0x20)",
		},
		{
			name: "message with invalid characters 2",
			protocol: &Protocol{
				mode: encodeMode,
			},
			inputMessage: string([]byte{0x58, 0x34, 0x76, 0x7F, 0x98, 0x55, 0x9D}),
			expectError:  ErrInvalidPayload.Error() + ": message must not contain non-printable ASCII characters (above 0x7E)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.protocol.setMessage(tt.inputMessage)
			matches, err := internal.MatchErrorString(err, tt.expectError)
			if err != nil {
				t.Fatalf("%v", err)
			} else if matches {
				return
			}

			// Input protocol should have mutated
			currentState := *tt.protocol
			expectedState := *tt.expectProtocol

			if !reflect.DeepEqual(currentState, expectedState) {
				t.Fatalf("mismatched final protocol state:\nGot:      %+v\nExpected: %+v\n", currentState, expectedState)
			}
		})
	}
}

func TestGetMessage(t *testing.T) {
	tests := []struct {
		name           string
		protocol       Protocol
		expectError    string
		expectMessage  string
		expectProtocol Protocol
	}{
		{
			name: "basic text",
			protocol: Protocol{
				mode:       decodeMode,
				rawMessage: "hello",
			},
			expectMessage: "hello",
			expectProtocol: Protocol{
				mode:       decodeMode,
				rawMessage: "",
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
			name: "no message",
			protocol: Protocol{
				mode: decodeMode,
			},
			expectError: ErrProtocolState.Error() + ": message is empty",
		},
		{
			name: "message too long",
			protocol: Protocol{
				mode:       decodeMode,
				rawMessage: strings.Repeat("hello world", maxMessageLen/10),
			},
			expectError: ErrProtocolViolation.Error() + ": message must be less than or equal to",
		},
		{
			name: "message too short",
			protocol: Protocol{
				mode:       decodeMode,
				rawMessage: "hi",
			},
			expectError: ErrProtocolViolation.Error() + ": message must be at least",
		},
		{
			name: "message with invalid characters 1",
			protocol: Protocol{
				mode:       decodeMode,
				rawMessage: string([]byte{0x12, 0x01, 0x00, 0x19, 0x54, 0x11}),
			},
			expectError: ErrProtocolViolation.Error() + ": message must not contain non-printable ASCII characters (below 0x20)",
		},
		{
			name: "message with invalid characters 2",
			protocol: Protocol{
				mode:       decodeMode,
				rawMessage: string([]byte{0x58, 0x34, 0x76, 0x7F, 0x98, 0x55, 0x9D}),
			},
			expectError: ErrProtocolViolation.Error() + ": message must not contain non-printable ASCII characters (above 0x7E)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			message, err := tt.protocol.GetMessage()
			matches, err := internal.MatchErrorString(err, tt.expectError)
			if err != nil {
				t.Fatalf("%v", err)
			} else if matches {
				return
			}

			if message != tt.expectMessage {
				t.Errorf("expected output message to be '%s' but got '%s'", tt.expectMessage, message)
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
