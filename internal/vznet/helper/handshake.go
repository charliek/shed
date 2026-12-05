package helper

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sync"
)

// The mutual challenge (V13). Each side proves it holds the credential with
// an HMAC-SHA256 over a transcript that names its role, the protocol, both
// fresh nonces and both processes' pids as each side sees them (its own pid,
// and its peer's from the socket, or from the launch for the launch
// connection). So:
//
//   - the credential never crosses the socket, and a proof is useless on
//     another connection (the other side's nonce is fresh each time);
//   - the server's proof is different from the holder's (the role), so one
//     side cannot be made to sign for the other;
//   - a proof relayed through a third process names that process's pid on
//     one side and the real peer's on the other, and fails;
//   - another helper's credential (a crossed record or socket) fails.
//
// The server proves first: a holder answers no proof to a caller that has
// not shown the credential.

const (
	roleServer = "shed vz-net/1 server proof"
	roleHolder = "shed vz-net/1 holder proof"
)

// NewCredential returns a fresh random credential.
func NewCredential() ([]byte, error) {
	b := make([]byte, CredentialSize)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// newNonce returns a fresh random nonce.
func newNonce() ([]byte, error) {
	b := make([]byte, NonceSize)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// decodeNonce reads a hex nonce of NonceSize bytes.
func decodeNonce(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != NonceSize {
		return nil, fmt.Errorf("a nonce is %d bytes of hex", NonceSize)
	}
	return b, nil
}

// proof is role's HMAC over the transcript.
func proof(cred []byte, role string, protocol int, serverNonce, holderNonce []byte, serverPID, holderPID int) []byte {
	m := hmac.New(sha256.New, cred)
	m.Write([]byte(role))
	m.Write([]byte{0})
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(protocol))
	m.Write(n[:])
	m.Write(serverNonce)
	m.Write(holderNonce)
	binary.BigEndian.PutUint64(n[:], uint64(serverPID))
	m.Write(n[:])
	binary.BigEndian.PutUint64(n[:], uint64(holderPID))
	m.Write(n[:])
	return m.Sum(nil)
}

// checkProof compares a hex proof with the expected one in constant time.
func checkProof(got string, want []byte) bool {
	b, err := hex.DecodeString(got)
	if err != nil || len(b) != len(want) {
		return false
	}
	return hmac.Equal(b, want)
}

// nonceCache remembers the server nonces a holder has answered, so the same
// hello is never answered twice (a replay is refused before any proof is
// computed). Bounded: the oldest are forgotten first; a forgotten nonce
// replayed still fails, because the holder's own nonce is fresh.
type nonceCache struct {
	mu    sync.Mutex
	seen  map[[NonceSize]byte]struct{}
	order [][NonceSize]byte
	max   int
}

func newNonceCache(max int) *nonceCache {
	return &nonceCache{seen: map[[NonceSize]byte]struct{}{}, max: max}
}

// add records n; false when it was seen already.
func (c *nonceCache) add(n []byte) bool {
	var k [NonceSize]byte
	copy(k[:], n)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.seen[k]; ok {
		return false
	}
	c.seen[k] = struct{}{}
	c.order = append(c.order, k)
	if len(c.order) > c.max {
		delete(c.seen, c.order[0])
		c.order = c.order[1:]
	}
	return true
}
