package netrules

import "github.com/charliek/shed/internal/config"

// Layer is what a server linked to an account service adds to the config's
// rule sets, all read from one state of its user source (one snapshot of
// the directory's lookup) and the runtime's fan-out generation.
type Layer struct {
	// Published is the member of the list the source holds (nil: none of
	// version 1). It is used only while Trusted: a list whose trust time
	// has ended gives no layer.
	Published *Member
	// HasUser reports whether the list names a user, while it is trusted
	// (nil: no list).
	HasUser func(string) bool
	// Gen is the fan-out generation current when the state was read.
	Gen uint64
	// Received, Marker, Trusted and Refused are the snapshot's fields of
	// the same names.
	Received, Marker, Trusted bool
	Refused                   string
}

// Linked is the snapshot of a server linked to an account service: the
// config's rule sets and the built-in ones, and the layer. The published
// member, its digest and its revision are the snapshot's only while the
// layer is trusted; otherwise it has none, and its organization names give
// nothing.
func Linked(cfg *config.ServerConfig, l Layer) *Snapshot {
	s := &Snapshot{
		cfg: cfg, Gen: l.Gen, Received: l.Received, Marker: l.Marker, Trusted: l.Trusted, Refused: l.Refused,
	}
	if l.Trusted {
		s.hasUser = l.HasUser
		if l.Published != nil {
			s.published = l.Published
			s.Digest, s.Revision = l.Published.Digest, l.Published.Revision
		}
	}
	return s
}
