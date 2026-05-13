package v1

import (
	"adsp/internal"
	"bytes"
	"encoding/binary"
	"fmt"
	"reflect"
	"strconv"
	"testing"
	"time"
)

func TestSerializeOuter(t *testing.T) {
	mockTime := time.Now()

	tests := []struct {
		name           string
		protocol       Protocol
		expectError    string
		expectProtocol Protocol
	}{
		{
			name: "basic text",
			protocol: Protocol{
				mode: encodeMode,
				outer: outerWireProtocol{
					versionID:  VersionID,
					timestamp:  mockTime.UnixMilli(),
					nonce:      []byte("nonce"),      // Produced by encrypt
					ciphertext: []byte("unreadable"), // Produced by encrypt
				},
			},
			expectProtocol: Protocol{
				mode: encodeMode,
				outer: outerWireProtocol{
					versionID: VersionID,
					timestamp: mockTime.UnixMilli(),
					// Nonce and ciphertext removed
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
			name: "no ciphertext",
			protocol: Protocol{
				mode: encodeMode,
			},
			expectError: ErrProtocolState.Error() + ": missing ciphertext: must call Encrypt() first",
		},
		{
			name: "missing nonce",
			protocol: Protocol{
				mode: encodeMode,
				outer: outerWireProtocol{
					versionID:  VersionID,
					timestamp:  mockTime.UnixMilli(),
					ciphertext: []byte("unreadable"), // Produced by encrypt
				},
			},
			expectError: ErrInternalError.Error() + ": outer nonce was not set",
		},
		{
			name: "missing timestamp",
			protocol: Protocol{
				mode: encodeMode,
				outer: outerWireProtocol{
					versionID:  VersionID,
					nonce:      []byte("nonce"),      // Produced by encrypt
					ciphertext: []byte("unreadable"), // Produced by encrypt
				},
			},
			expectError: ErrInternalError.Error() + ": outer timestamp was not set",
		},
		{
			name: "missing versionid",
			protocol: Protocol{
				mode: encodeMode,
				outer: outerWireProtocol{
					timestamp:  mockTime.UnixMilli(),
					nonce:      []byte("nonce"),      // Produced by encrypt
					ciphertext: []byte("unreadable"), // Produced by encrypt
				},
			},
			expectError: ErrInternalError.Error() + ": outer version ID was not set",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.protocol.SerializeOuter()
			matches, err := internal.MatchErrorString(err, tt.expectError)
			if err != nil {
				t.Fatalf("%v", err)
			} else if matches {
				return
			}

			if len(tt.protocol.outerPayload) == 0 {
				t.Fatalf("serialization produced no payload bytes")
			}

			// Pass through actual payload
			tt.expectProtocol.outerPayload = tt.protocol.outerPayload

			// Input protocol should have mutated
			currentState := tt.protocol
			expectedState := tt.expectProtocol

			if !reflect.DeepEqual(currentState, expectedState) {
				t.Fatalf("mismatched final protocol state:\nGot:      %+v\nExpected: %+v\n", currentState, expectedState)
			}
		})
	}
}

func TestDeserializeOuter(t *testing.T) {
	// Quick happy path test for encoder entry func
	_, err := NewDecoder([]byte("raw packet bytes"), DefaultTimeWindow)
	if err != nil {
		t.Fatalf("decoder new() function failed happy path: %v", err)
	}

	// Need something variable for payload so multiple test runs at the same time dont trigger duplicate packet errors
	uniquePayload := make([]byte, 8)
	binary.BigEndian.PutUint64(uniquePayload, uint64(time.Now().UnixNano()))

	testMockTime := time.Now()

	timestampSerializer := func(timestamp time.Time) (timeBytes []byte) {
		timeBytes = make([]byte, lenTimestamp)
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.BigEndian, timestamp.UnixMilli())
		timeBytes = buf.Bytes()
		return
	}

	mockNonce := bytes.Repeat([]byte("a"), lenNonce)

	tests := []struct {
		name                 string
		protocol             Protocol
		customPayloadBuilder func() (payload []byte)
		expectError          string
		expectProtocol       Protocol
	}{
		{
			name: "basic",
			protocol: Protocol{
				mode:        decodeMode,
				packetTime:  testMockTime,
				maxTimeSkew: DefaultTimeWindow,
				outer: outerWireProtocol{
					versionID: VersionID,
					timestamp: testMockTime.UnixMilli(),
				},
			},
			customPayloadBuilder: func() (payload []byte) {
				payload = append(payload, 0x01)
				payload = append(payload, timestampSerializer(testMockTime)...)
				payload = append(payload, mockNonce...)
				payload = append(payload, []byte{0x01, 0x00}...)
				payload = append(payload, uniquePayload...)
				payload = append(payload, []byte{0x00}...)
				payload = append(payload, bytes.Repeat([]byte("a"), minPaddingLen+lenTag)...)
				return
			},
			expectProtocol: Protocol{
				mode:        decodeMode,
				packetTime:  testMockTime,
				maxTimeSkew: DefaultTimeWindow,
				outer: outerWireProtocol{
					versionID: VersionID,
					timestamp: testMockTime.UnixMilli(),
					nonce:     mockNonce,
					// Hand crafted
					ciphertext: append([]byte{0x01, 0x00},
						append(uniquePayload,
							append([]byte{0x00}, bytes.Repeat([]byte("a"), minPaddingLen+lenTag)...)...)...),
				},
			},
		},
		{
			// Repeating the same packet above should trigger replay protection (replay package has internal persistent tracking)
			name: "duplicate packet",
			protocol: Protocol{
				mode:        decodeMode,
				packetTime:  testMockTime,
				maxTimeSkew: DefaultTimeWindow,
				outer: outerWireProtocol{
					versionID: VersionID,
					timestamp: testMockTime.UnixMilli(),
				},
			},
			customPayloadBuilder: func() (payload []byte) {
				payload = append(payload, 0x01)
				payload = append(payload, timestampSerializer(testMockTime)...)
				payload = append(payload, mockNonce...)
				payload = append(payload, []byte{0x01, 0x00}...)
				payload = append(payload, uniquePayload...)
				payload = append(payload, []byte{0x00}...)
				payload = append(payload, bytes.Repeat([]byte("a"), minPaddingLen+lenTag)...)
				return
			},
			expectError: ErrProtocolViolation.Error() + ": duplicate packet detected",
		},
		{
			name: "invalid version",
			protocol: Protocol{
				mode: decodeMode,
				outer: outerWireProtocol{
					versionID: 3,
				},
			},
			customPayloadBuilder: func() (payload []byte) {
				payload = append(payload, VersionID)
				payload = append(payload, timestampSerializer(testMockTime)...)
				payload = append(payload, mockNonce...)
				payload = append(payload, []byte{0x01, 0x00}...)
				payload = append(payload, uniquePayload...)
				payload = append(payload, []byte{0x00}...)
				payload = append(payload, bytes.Repeat([]byte("a"), minPaddingLen+lenTag)...)
				return
			},
			expectError: ErrProtocolViolation.Error() + ": expected version field to be 3, got " + fmt.Sprintf("%d", VersionID),
		},
		{
			name: "replayed old packet timestamp",
			protocol: Protocol{
				mode:        decodeMode,
				packetTime:  testMockTime,
				maxTimeSkew: DefaultTimeWindow,
				outer: outerWireProtocol{
					versionID: VersionID,
					timestamp: testMockTime.UnixMilli(),
				},
			},
			customPayloadBuilder: func() (payload []byte) {
				payload = append(payload, VersionID)
				payload = append(payload, timestampSerializer(testMockTime.Add(-1*time.Hour))...)
				payload = append(payload, mockNonce...)
				payload = append(payload, []byte{0x01, 0x00}...)
				payload = append(payload, uniquePayload...)
				payload = append(payload, []byte{0x00}...)
				payload = append(payload, bytes.Repeat([]byte("a"), minPaddingLen+lenTag)...)
				return
			},
			expectError: ErrProtocolViolation.Error() + ": timestamp is before validity window",
		},
		{
			name: "ciphertext too long",
			protocol: Protocol{
				mode:        decodeMode,
				packetTime:  testMockTime,
				maxTimeSkew: DefaultTimeWindow,
				outer: outerWireProtocol{
					versionID: VersionID,
					timestamp: testMockTime.UnixMilli(),
				},
			},
			customPayloadBuilder: func() (payload []byte) {
				payload = append(payload, VersionID)
				payload = append(payload, timestampSerializer(testMockTime)...)
				payload = append(payload, mockNonce...)
				payload = append(payload, []byte{0x01, 0x00}...)
				payload = append(payload, bytes.Repeat([]byte("a"), maxMessageLen+1)...)
				payload = append(payload, []byte{0x00}...)
				payload = append(payload, bytes.Repeat([]byte("b"), maxPaddingLen+lenTag)...)
				return
			},
			expectError: ErrProtocolViolation.Error() + ": invalid cipher text length " +
				strconv.Itoa(maxInnerPayloadLen+lenTag+1) + ": must not be greater than " +
				strconv.Itoa(maxInnerPayloadLen+lenTag) + " byte(s)",
		},
		{
			name: "invalid mode",
			protocol: Protocol{
				mode: encodeMode,
			},
			expectError: "function not applicable to " + encodeMode + " mode",
		},
		{
			name: "no outer payload",
			protocol: Protocol{
				mode: decodeMode,
			},
			expectError: ErrProtocolState.Error() + ": missing raw outer payload: must call SetPacketPayload() first",
		},
		{
			name: "payload too small",
			protocol: Protocol{
				mode:         decodeMode,
				outerPayload: bytes.Repeat([]byte("a"), minTotalPacketLen-1),
			},
			expectError: ErrProtocolViolation.Error() + ": invalid packet length " +
				strconv.Itoa(minTotalPacketLen-1) + ": must be minimum length of " +
				strconv.Itoa(minTotalPacketLen),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.customPayloadBuilder != nil {
				tt.protocol.outerPayload = tt.customPayloadBuilder()
			}

			err := tt.protocol.DeserializeOuter()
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
