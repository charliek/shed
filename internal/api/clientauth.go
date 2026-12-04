package api

import (
	"context"
	"crypto/x509"
	"log"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
)

// clientAllowedRoutes is the whole surface a service client may reach, as
// "METHOD pattern" with chi's route pattern normalized by normalizeRoutePattern.
// Everything else is 403 FORBIDDEN (deny by default). The patterns with {name}
// additionally require that the client owns the shed (else 404).
//
// client_routes_test.go walks Router() and fails when a registered route is
// neither here nor on its explicit forbidden list, so a new route cannot
// become reachable by a client by accident.
var clientAllowedRoutes = map[string]bool{
	"GET /api/info":                true,
	"GET /api/images":              true,
	"GET /api/sheds":               true,
	"POST /api/sheds":              true,
	"GET /api/sheds/{name}":        true,
	"DELETE /api/sheds/{name}":     true,
	"POST /api/sheds/{name}/start": true,
	"POST /api/sheds/{name}/stop":  true,
	"POST /api/sheds/{name}/exec":  true,
	// The activity feed: the handler shows a client its own sheds' events
	// only (plan 039 §3.9).
	"GET /api/activity": true,
	// Its own sheds' network status and the gate's decisions for them
	// (plan 043 §3.6). Not the server's rule sets (GET /api/network/rules):
	// a person's route; a client sees its sheds' sets on these.
	"GET /api/sheds/{name}/network":     true,
	"GET /api/sheds/{name}/network/log": true,
	// The machines held against the account service's limits: a client
	// sees the organization's only (plan 041 §3.4). Not extend: a client
	// cannot extend a lease.
	"GET /api/cloud/usage": true,
}

// normalizeRoutePattern drops a trailing "/" from a chi route pattern (but
// not from "/"). chi serves "/api/sheds" and "/api/sheds/" with the same
// handler (a Route's Get("/")), and Find reports whichever form the request
// used, so the allowlist compares the normalized form.
func normalizeRoutePattern(p string) string {
	if len(p) > 1 {
		return strings.TrimSuffix(p, "/")
	}
	return p
}

// routePath is the path chi routes on: the raw (still-escaped) path when the
// URL has one, as chi's own routeHTTP does, so the pattern and the {name}
// param resolved here are the ones the handler will see.
func routePath(r *http.Request) string {
	p := r.URL.Path
	if r.URL.RawPath != "" {
		p = r.URL.RawPath
	}
	if p == "" {
		p = "/"
	}
	return p
}

// serveServiceClient authorizes and dispatches one request from a service
// client whose certificate already passed the expiry and shape checks and
// whose name is a configured client.
//
// The auth middleware runs at the root, before chi has routed, so the route
// is resolved here with the router's own Find. A route that is not on the
// allowlist (including an unknown path or a wrong method) is 403 FORBIDDEN.
// On a {name} route the shed must exist and be owned by this client; a
// missing shed and someone else's shed get the same 404 SHED_NOT_FOUND, so a
// client cannot learn which names other callers use.
func (s *Server) serveServiceClient(w http.ResponseWriter, r *http.Request, next http.Handler, name string, cc *config.ServiceClientConfig, leaf *x509.Certificate) {
	pattern := ""
	rctx := chi.NewRouteContext()
	if s.mux != nil {
		pattern = s.mux.Find(rctx, r.Method, routePath(r))
	}
	route := ""
	if pattern != "" {
		route = normalizeRoutePattern(pattern)
	}
	if e := auditEntryFrom(r.Context()); e != nil {
		e.route = route
		if strings.Contains(pattern, "{name}") {
			e.shed = rctx.URLParam("name")
		}
	}
	if pattern == "" || !clientAllowedRoutes[r.Method+" "+route] {
		writeError(w, http.StatusForbidden, config.ErrForbidden, "route not available to service clients")
		return
	}
	// The caller, and with it the client's principal, is on the context
	// before anything below asks the backend: the access guard refuses a
	// lookup that carries no principal.
	caller := Caller{Kind: CallerClient, Name: name, Client: cc, Serial: certSerial(leaf)}
	ctx := withCaller(r.Context(), caller)
	if strings.Contains(pattern, "{name}") {
		// The backend checks the owner again against the shed it loads,
		// under its per-shed lock (and exec at the dial): this lookup alone
		// would let an operation that waits (a lock, a slow body) act on a
		// shed someone else recreated under the name in the meantime.
		ctx = backend.WithRequiredOwner(ctx, name)
		shedName := rctx.URLParam("name")
		owned, err := s.clientOwnsShed(ctx, shedName, name)
		if err != nil {
			// The lookup failed for a reason the guard does not mask (it
			// answers a record it cannot read as not found to a service
			// client, logging the detail; see backend.Guard.maskLookup), such
			// as a request with no principal: a server fault.
			log.Printf("service client %q: look up shed %q: %v", name, shedName, err)
			writeError(w, http.StatusInternalServerError, config.ErrBackendError, "could not look up shed "+shedName)
			return
		}
		if !owned {
			writeError(w, http.StatusNotFound, config.ErrShedNotFound, "shed not found: "+shedName)
			return
		}
	}
	next.ServeHTTP(w, r.WithContext(ctx))
}

// clientOwnsShed reports whether shedName names an existing shed whose owner
// is client. An invalid name is never looked up. A missing shed is (false,
// nil), and so is one whose record cannot be read (the guard answers that as
// not found to a service client); err is set only when the lookup failed for
// another reason.
//
// ctx carries the client's principal and its required owner, so the backend
// and the access guard each refuse another caller's shed as not found.
func (s *Server) clientOwnsShed(ctx context.Context, shedName, client string) (bool, error) {
	if config.ValidateShedName(shedName) != nil {
		return false, nil
	}
	shed, err := s.backend.GetShed(ctx, shedName)
	if err != nil {
		if status, _, _ := mapBackendError(err); status == http.StatusNotFound {
			return false, nil
		}
		return false, err
	}
	return shed != nil && shed.Owner == client, nil
}
