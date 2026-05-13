package v1

import (
	"adsp/internal"
	"bytes"
	"reflect"
	"testing"
)

func TestGetPacketPayload(t *testing.T) {
	tests := []struct {
		name           string
		protocol       Protocol
		expectError    string
		expectProtocol Protocol
	}{
		{
			name: "basic",
			protocol: Protocol{
				mode:         encodeMode,
				outerPayload: []byte("hello"),
			},
			expectProtocol: Protocol{
				mode:         encodeMode,
				outerPayload: []byte("hello"),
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
			name: "no payload",
			protocol: Protocol{
				mode: encodeMode,
			},
			expectError: ErrProtocolState.Error() + ": no packet available",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotPayload, err := tt.protocol.GetPacketPayload()
			matches, err := internal.MatchErrorString(err, tt.expectError)
			if err != nil {
				t.Fatalf("%v", err)
			} else if matches {
				return
			}

			// Input protocol should NOT have mutated
			currentState := tt.protocol
			expectedState := tt.expectProtocol

			if !reflect.DeepEqual(currentState, expectedState) {
				t.Fatalf("mismatched final protocol state:\nGot:      %+v\nExpected: %+v\n", currentState, expectedState)
			}

			// Modify result byte slice, attempting to change internal protocol slice
			gotPayload[0] = gotPayload[0] + 1

			if bytes.Equal(gotPayload, tt.protocol.outerPayload) {
				t.Fatalf("modification of produced byte slice also modified internal protocol byte slice")
			}
		})
	}
}

func TestSetPacketPayload(t *testing.T) {
	tests := []struct {
		name           string
		protocol       Protocol
		inputPacket    []byte
		expectError    string
		expectProtocol Protocol
	}{
		{
			name: "basic",
			protocol: Protocol{
				mode: decodeMode,
			},
			inputPacket: []byte("hello"),
			expectProtocol: Protocol{
				mode:         decodeMode,
				outerPayload: []byte("hello"),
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
			name: "payload already present",
			protocol: Protocol{
				mode:         decodeMode,
				outerPayload: []byte("hello"),
			},
			expectError: ErrProtocolState.Error() + ": packet payload is already loaded (setPacketPayload was already called)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.protocol.setPacketPayload(tt.inputPacket)
			matches, err := internal.MatchErrorString(err, tt.expectError)
			if err != nil {
				t.Fatalf("%v", err)
			} else if matches {
				return
			}

			// Input protocol should NOT have mutated
			currentState := tt.protocol
			expectedState := tt.expectProtocol

			if !reflect.DeepEqual(currentState, expectedState) {
				t.Fatalf("mismatched final protocol state:\nGot:      %+v\nExpected: %+v\n", currentState, expectedState)
			}

			// Modify internal byte slice, attempting to change result protocol slice
			tt.protocol.outerPayload[0] = tt.protocol.outerPayload[0] + 1

			if bytes.Equal(tt.inputPacket, tt.protocol.outerPayload) {
				t.Fatalf("modification of internal byte slice also modified caller's byte slice")
			}
		})
	}
}
