package netrules

import "github.com/charliek/shed/internal/config"

// Static is the catalog of a server with no account service: the config's
// rule sets and the built-in ones, no published layer. It has not received
// published rules, holds no marker, and is always trusted.
func Static(cfg *config.ServerConfig) Catalog {
	return staticCatalog{cfg: cfg}
}

type staticCatalog struct {
	cfg *config.ServerConfig
}

// Snapshot is a new snapshot of the config each time (one that is never
// shared, so a caller cannot change another's).
func (c staticCatalog) Snapshot() *Snapshot {
	return &Snapshot{cfg: c.cfg, Trusted: true}
}
