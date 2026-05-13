package v1

import (
	"adsp/internal"
	"bufio"
	"bytes"
	"reflect"
	"testing"
)

// Spot check raw output fields
func TestDumpState(t *testing.T) {
	tests := []struct {
		name           string
		protocol       *Protocol
		expectError    string
		expectedText   string
		expectProtocol *Protocol
	}{
		{
			name: "basic",
			protocol: &Protocol{
				mode: decodeMode,
				outer: outerWireProtocol{
					versionID: VersionID,
				},
				outerPayload: []byte("hello"),
			},
			expectProtocol: &Protocol{
				mode: decodeMode,
				outer: outerWireProtocol{
					versionID: VersionID,
				},
				outerPayload: []byte("hello"),
			},
			expectedText: `==========================================
Protocol Object Info:
  Mode: decoding
  Init Time: [not set]
  Validity Window: [not set]
==========================================
Protocol Build State:
  Raw Text Message: [not set]

  Inner Payload Fields:
    Next Length: 0
    Message: [not set]
    Terminator: 0x00
    Padding: [not set]
  Inner Payload Bytes: [not set]

  Outer Payload Fields:
    Version ID: 1
    Timestamp: 0
    Nonce: [not set]
    Ciphertext: [not set]
  Outer Payload Bytes: (len: 5 byte(s)) 
00000000  68 65 6c 6c 6f                                    |hello|
==========================================
`,
		},
		{
			name:        "call on non-initialized protocol",
			expectError: "cannot dump state on an uninitialized protocol object",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var output bytes.Buffer
			destination := bufio.NewWriter(&output)

			err := tt.protocol.DumpState(destination)
			matches, err := internal.MatchErrorString(err, tt.expectError)
			if err != nil {
				t.Fatalf("%v", err)
			} else if matches {
				return
			}
			err = destination.Flush()
			if err != nil {
				t.Fatalf("failed to flush bytes buffer: %v", err)
			}

			// Input protocol should NOT have mutated
			currentState := *tt.protocol
			expectedState := *tt.expectProtocol

			if !reflect.DeepEqual(currentState, expectedState) {
				t.Fatalf("mismatched final protocol state:\nGot:      %+v\nExpected: %+v\n", currentState, expectedState)
			}

			gotOut := output.String()
			if gotOut == "" {
				t.Fatalf("expected output text, but got none")
			}

			if gotOut != tt.expectedText {
				t.Fatalf("mismatched output text:\nGot:      %s\nExpected: %s\n", gotOut, tt.expectedText)
			}
		})
	}
}
