package replay

import (
	"adsp/internal"
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"time"
)

func TestCheckTimeWindow(t *testing.T) {
	baseReferenceTime := time.Now()

	tests := []struct {
		name            string
		packetTimestamp int64
		referenceTime   time.Time
		validWindow     time.Duration
		expectError     string
	}{
		{
			name:            "empty reference time",
			packetTimestamp: baseReferenceTime.Add(1 * time.Second).UnixMilli(),
			validWindow:     5 * time.Second,
			expectError:     "received reference time of 0, this is probably a bug",
		},
		{
			name:            "within valid window future",
			packetTimestamp: baseReferenceTime.Add(1 * time.Second).UnixMilli(),
			referenceTime:   baseReferenceTime,
			validWindow:     5 * time.Second,
		},
		{
			name:            "within valid window past",
			packetTimestamp: baseReferenceTime.Add(-1 * time.Second).UnixMilli(),
			referenceTime:   baseReferenceTime,
			validWindow:     5 * time.Second,
		},
		{
			name:            "near same",
			packetTimestamp: baseReferenceTime.UnixMilli(),
			referenceTime:   baseReferenceTime,
			validWindow:     1 * time.Second,
		},
		{
			name:            "after boundary",
			packetTimestamp: baseReferenceTime.Add(16 * time.Second).UnixMilli(),
			referenceTime:   baseReferenceTime,
			validWindow:     15 * time.Second,
			expectError:     "timestamp is after validity window",
		},
		{
			name:            "before boundary",
			packetTimestamp: baseReferenceTime.Add(-16 * time.Second).UnixMilli(),
			referenceTime:   baseReferenceTime,
			validWindow:     15 * time.Second,
			expectError:     "timestamp is before validity window",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckTimeWindow(tt.packetTimestamp, tt.referenceTime, tt.validWindow)
			matches, err := internal.MatchErrorString(err, tt.expectError)
			if err != nil {
				t.Fatalf("%v", err)
			} else if matches {
				return
			}
		})
	}
}

func TestCheckDuplicatePacket(t *testing.T) {
	testTime := time.Now()
	baseTime := testTime.UnixMilli()

	// Hash depends on now time, pre calculate (same logic as in test, but we are testing replay behavior not packet id construction)
	timestampBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(timestampBytes, uint64(baseTime))

	// Create unique identifier for this packet
	buf := make([]byte, 0, 1+8+1+2)
	buf = append(buf, 1)
	buf = append(buf, timestampBytes...)
	buf = append(buf, []byte{0x1}...)
	buf = append(buf, []byte("hi")...)
	packetIdentifer := sha256.Sum256(buf)

	tests := []struct {
		name              string
		initialBucket     map[int64]map[[32]byte]int64
		bucketSizeMs      int64
		retentionMs       int64
		version           uint8
		epochMilliseconds int64
		nonce             []byte
		ciphertext        []byte
		expectError       string
		expectBucket      map[int64]map[[32]byte]int64
	}{
		{
			name:              "basic",
			initialBucket:     make(map[int64]map[[32]byte]int64),
			bucketSizeMs:      200,
			retentionMs:       800,
			version:           1,
			epochMilliseconds: baseTime,
			nonce:             []byte{0x1},
			ciphertext:        []byte("hi"),
			expectBucket: map[int64]map[[32]byte]int64{
				baseTime / 200: {
					packetIdentifer: baseTime,
				},
			},
		},
		{
			name: "duplicate",
			initialBucket: map[int64]map[[32]byte]int64{
				baseTime / 200: {
					packetIdentifer: baseTime,
				},
			},
			bucketSizeMs:      200,
			retentionMs:       800,
			version:           1,
			epochMilliseconds: baseTime,
			nonce:             []byte{0x1},
			ciphertext:        []byte("hi"),
			expectBucket: map[int64]map[[32]byte]int64{
				baseTime / 200: {
					packetIdentifer: baseTime,
				},
			},
			expectError: "duplicate packet detected (id:",
		},
		{
			name: "old entry expired from cache (real time)",
			initialBucket: map[int64]map[[32]byte]int64{
				baseTime - testTime.Add(-1*time.Millisecond).UnixMilli(): {
					{0x01}: baseTime,
				},
			},
			bucketSizeMs:      1,
			retentionMs:       1,
			version:           1,
			epochMilliseconds: baseTime,
			nonce:             []byte{0x1},
			ciphertext:        []byte("hi"),
			expectBucket: map[int64]map[[32]byte]int64{
				baseTime / 1: {
					packetIdentifer: baseTime,
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			replayMutex.Lock()
			bucketSizeMs = tt.bucketSizeMs
			retentionMs = tt.retentionMs
			replayBuckets = tt.initialBucket
			replayMutex.Unlock()

			err := CheckDuplicatePacket(tt.version, tt.epochMilliseconds, tt.nonce, tt.ciphertext)
			matches, err := internal.MatchErrorString(err, tt.expectError)
			if err != nil {
				t.Fatalf("%v", err)
			} else if matches {
				return
			}

			if len(replayBuckets) != len(tt.expectBucket) {
				t.Fatalf("replay bucket actual vs expected lengths are not equal: got %d - expected %d\nGot:      %+v\nExpected: %+v\n",
					len(replayBuckets), len(tt.expectBucket), replayBuckets, tt.expectBucket)
			}

			for gotTimeSlice, packetIDs := range replayBuckets {
				expectPacketIDs, ok := tt.expectBucket[gotTimeSlice]
				if !ok {
					t.Fatalf("expected bucket time slice key '%d' is not present in actual bucket\nGot:      %+v\nExpected: %+v\n",
						gotTimeSlice, replayBuckets, tt.expectBucket)
				}

				if len(packetIDs) != len(expectPacketIDs) {
					t.Fatalf("replay bucket for time slice '%d' does not equal expected: got: %d - expect: %d\nGot:      %+v\nExpected: %+v\n",
						gotTimeSlice, len(packetIDs), len(expectPacketIDs), replayBuckets, tt.expectBucket)
				}

				for packetID, TTL := range packetIDs {
					gotTTL, ok := expectPacketIDs[packetID]
					if !ok {
						t.Fatalf("expected bucket time slice key '%d' for packet id '%x' to have ttl '%d', but found none\nGot:      %+v\nExpected: %+v\n",
							gotTimeSlice, packetID, TTL, replayBuckets, tt.expectBucket)
					}

					if TTL != gotTTL {
						t.Fatalf("expected bucket time slice key '%d' for packet id '%x' to have ttl '%d', but found '%d'\nGot:      %+v\nExpected: %+v\n",
							gotTimeSlice, packetID, TTL, gotTTL, replayBuckets, tt.expectBucket)
					}
				}
			}
		})
	}
}
