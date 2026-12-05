package vznet

import (
	"encoding/binary"
	"time"
)

// SNTP at the gateway (plan 044 V10): the guest's timesyncd is told the
// gateway is its NTP server (DHCP option 42) and is answered from the
// host's clock, in every restricted mode.

const (
	ntpPort        = 123
	ntpPacketLen   = 48
	ntpEpochOffset = 2208988800 // seconds from 1900 to 1970
	ntpModeClient  = 3
	ntpModeServer  = 4
)

// ntpStamp is t as an NTP timestamp.
func ntpStamp(t time.Time) uint64 {
	secs := uint64(t.Unix() + ntpEpochOffset)
	frac := uint64(t.Nanosecond()) << 32 / 1e9
	return secs<<32 | frac
}

// sntpReply answers one client request received at recv, transmitted at
// now; ok false for anything that is not a client request (a server's or
// a broadcast message, a short one).
func sntpReply(req []byte, recv, now time.Time) ([]byte, bool) {
	if len(req) < ntpPacketLen || req[0]&7 != ntpModeClient {
		return nil, false
	}
	vn := (req[0] >> 3) & 7
	if vn < 1 || vn > 4 {
		return nil, false
	}
	out := make([]byte, ntpPacketLen)
	out[0] = vn<<3 | ntpModeServer             // leap 0, the client's version
	out[1] = 2                                 // stratum: the host's clock, synchronised from elsewhere
	out[2] = req[2]                            // poll
	out[3] = 0xec                              // precision: about 2^-20 s
	binary.BigEndian.PutUint32(out[8:12], 655) // root dispersion: about 10 ms
	copy(out[12:16], []byte{127, 127, 1, 1})   // reference id
	binary.BigEndian.PutUint64(out[16:24], ntpStamp(recv))
	copy(out[24:32], req[40:48]) // originate: the client's transmit time
	binary.BigEndian.PutUint64(out[32:40], ntpStamp(recv))
	binary.BigEndian.PutUint64(out[40:48], ntpStamp(now))
	return out, true
}
