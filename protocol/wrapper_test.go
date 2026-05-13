package protocol

import (
	"adsp/internal"
	v1 "adsp/protocol/v1"
	"strings"
	"testing"
	"time"
)

func TestRoundTrip(t *testing.T) {
	tests := []struct {
		name               string
		version            uint8
		inputText          string
		corruptPacket      bool
		encryptionKey      string
		timeWindow         time.Duration
		expectCreateError  string
		expectExtractError string
	}{
		{
			name:              "unsupported version id",
			version:           0,
			inputText:         `{"rawMessage":"hello","action":"go"}`,
			expectCreateError: "unsupported protocol version: 0",
		},
		{
			name:          "v1 happy path",
			version:       v1.VersionID,
			inputText:     `{"rawMessage":"hello","action":"go"}`,
			encryptionKey: strings.Repeat("a", v1.KeyLength),
			timeWindow:    v1.DefaultTimeWindow,
		},
		{
			name:    "v1 binary input",
			version: v1.VersionID,
			inputText: string([]byte{
				0x2d, 0x31, 0x47, 0x14,
				0xef, 0xac, 0x40, 0x87,
				0x4f, 0x6c, 0x28, 0xf0,
				0xf0, 0xb3, 0xc6, 0xe1,
				0x4b, 0x56, 0xd6, 0x0d,
				0x84, 0x58, 0xe3, 0x3b,
				0x57, 0xfa, 0x61, 0x28,
				0xad, 0x96, 0xc7, 0x46,
				0x2d, 0x10, 0xd4, 0x6b,
			}),
			encryptionKey:     strings.Repeat("a", v1.KeyLength),
			timeWindow:        v1.DefaultTimeWindow,
			expectCreateError: v1.ErrInvalidPayload.Error() + ": message must not contain non-printable ASCII characters",
		},
		{
			name:               "v1 corrupted packet",
			version:            v1.VersionID,
			inputText:          `{"rawMessage":"hello","action":"go"}`,
			corruptPacket:      true,
			encryptionKey:      strings.Repeat("a", v1.KeyLength),
			timeWindow:         v1.DefaultTimeWindow,
			expectExtractError: v1.ErrProtocolViolation.Error() + ": failed decryption of cipher text",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload, err := Create(tt.inputText, []byte(tt.encryptionKey), tt.version)
			matches, err := internal.MatchErrorString(err, tt.expectCreateError)
			if err != nil {
				t.Fatalf("Create: %v", err)
			} else if matches {
				return
			}

			if tt.corruptPacket {
				payload[len(payload)/2] = payload[len(payload)/2] + 1
			}

			gotMessage, err := Extract(payload, []byte(tt.encryptionKey), tt.timeWindow)
			matches, err = internal.MatchErrorString(err, tt.expectExtractError)
			if err != nil {
				t.Fatalf("Extract: %v", err)
			} else if matches {
				return
			}

			if gotMessage != tt.inputText {
				t.Fatalf("expected message '%s', but got '%s'", tt.inputText, gotMessage)
			}
		})
	}
}
