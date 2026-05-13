package replay

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sync"
	"time"
)

// Persistent replay cache
var (
	replayMutex   sync.Mutex
	replayBuckets = make(map[int64]map[[32]byte]int64)

	bucketSizeMs int64 = int64(time.Minute / time.Millisecond)
	retentionMs  int64 = int64(5 * time.Minute / time.Millisecond)
)

// Checks if packet timestamp epoch milliseconds is before or after the allowed validity window
func CheckTimeWindow(packetTimestamp int64, referenceTime time.Time, validityWindow time.Duration) (err error) {
	// Only check if reference time is empty, its created by us (as opposed to packet time which could be zero during an attack)
	if referenceTime.IsZero() {
		err = fmt.Errorf("received reference time of 0, this is probably a bug")
		return
	}
	embeddedPacketTime := time.UnixMilli(packetTimestamp)
	if embeddedPacketTime.After(referenceTime.Add(validityWindow)) {
		diff := embeddedPacketTime.Sub(referenceTime)
		err = fmt.Errorf("timestamp is after validity window (%s from now)", diff)
		return
	}
	if embeddedPacketTime.Before(referenceTime.Add(-validityWindow)) {
		diff := embeddedPacketTime.Sub(referenceTime)
		err = fmt.Errorf("timestamp is before validity window (%s before now)", diff)
		return
	}
	return
}

// Checks if the specific packet has been seen before (runtime duplicate checks only)
func CheckDuplicatePacket(version uint8, packetTimestampEpochMilli int64, nonce, ciphertext []byte) (err error) {
	replayMutex.Lock()
	defer replayMutex.Unlock()

	nowMs := time.Now().UnixMilli()

	timestampBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(timestampBytes, uint64(packetTimestampEpochMilli))

	// Create unique identifier for this packet
	buf := make([]byte, 0, 1+8+len(nonce)+len(ciphertext))
	buf = append(buf, version)
	buf = append(buf, timestampBytes...)
	buf = append(buf, nonce...)
	buf = append(buf, ciphertext...)
	packetIdentifer := sha256.Sum256(buf)

	bucket := packetTimestampEpochMilli / bucketSizeMs
	cutoff := nowMs - retentionMs
	cutoffBucket := cutoff / bucketSizeMs

	// Get bucket
	cache, ok := replayBuckets[bucket]
	if !ok {
		cache = make(map[[32]byte]int64)
		replayBuckets[bucket] = cache
	}

	// Duplicate packet check
	_, seen := cache[packetIdentifer]
	if seen {
		err = fmt.Errorf("duplicate packet detected (id:%x)", packetIdentifer)
		return
	}

	cache[packetIdentifer] = packetTimestampEpochMilli

	// Evict stale buckets
	for timeSlot := range replayBuckets {
		if timeSlot < cutoffBucket {
			delete(replayBuckets, timeSlot)
		}
	}

	return
}
