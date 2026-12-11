package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
)

// GenesisHash anchors the first event of a chain.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// StoredEvent is an Event with its position in the hash chain.
type StoredEvent struct {
	Event
	Seq      int64  `json:"seq"`
	PrevHash string `json:"prevHash"`
	Hash     string `json:"hash"`
	// Cursor is the opaque storage position (not part of the hash).
	Cursor string `json:"cursor,omitempty"`
}

// ComputeHash returns SHA-256(prevHash ‖ seq ‖ canonical JSON(event)).
// encoding/json sorts map keys, so Details hashes deterministically.
func ComputeHash(prevHash string, seq int64, event Event) (string, error) {
	event.Time = event.Time.UTC()
	raw, err := json.Marshal(event)
	if err != nil {
		return "", err
	}
	sum := sha256.New()
	sum.Write([]byte(prevHash))
	sum.Write([]byte{0})
	sum.Write([]byte(strconv.FormatInt(seq, 10)))
	sum.Write([]byte{0})
	sum.Write(raw)
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// VerifyResult reports the integrity of a contiguous window of events.
type VerifyResult struct {
	Valid     bool   `json:"valid"`
	Checked   int    `json:"checked"`
	Truncated bool   `json:"truncated"`
	BrokenAt  int64  `json:"brokenAt,omitempty"`
	HeadSeq   int64  `json:"headSeq"`
	HeadHash  string `json:"headHash,omitempty"`
}

// VerifyChain checks events in ascending seq order. The first event is
// trusted as anchor only if it is the genesis event; otherwise the window is
// reported as truncated.
func VerifyChain(events []StoredEvent) VerifyResult {
	result := VerifyResult{Valid: true}
	for i, stored := range events {
		result.Checked++
		if i == 0 {
			if stored.Seq != 1 || stored.PrevHash != GenesisHash {
				result.Truncated = true
			}
		} else if stored.Seq != events[i-1].Seq+1 || stored.PrevHash != events[i-1].Hash {
			result.Valid, result.BrokenAt = false, stored.Seq
			return result
		}
		hash, err := ComputeHash(stored.PrevHash, stored.Seq, stored.Event)
		if err != nil || hash != stored.Hash {
			result.Valid, result.BrokenAt = false, stored.Seq
			return result
		}
		result.HeadSeq, result.HeadHash = stored.Seq, stored.Hash
	}
	return result
}
