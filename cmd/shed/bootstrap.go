package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/sdk"
	sdkbootstrap "github.com/charliek/shed/sdk/bootstrap"
)

// bootstrapCredentialFn is the bootstrap entry point used by the credential
// refresh path, overridable in tests to avoid spawning a real ssh subprocess.
// identityFile is the entry's identity_file ("" for none), already checked by
// the caller (bootstrapEntryCredential).
var bootstrapCredentialFn = bootstrapServerCredential

// bootstrapEntryCredential is how every CLI path reaches the bootstrap seam
// for an entry (add, --refetch, the refresh, the tunnel daemon's mint): the
// entry's identity_file is checked first (config.IdentityFileKey: its value,
// the file, and its public key, now), and one that cannot be used fails here,
// named for the entry, before ssh is spawned. entry names the entry in that
// message.
//
// entryKey is the fingerprint of the identity file's public key ("" without
// one), learned BEFORE ssh runs: every caller holds the certificate the
// server issues to it (config.IssuedCertificateKey), so the entry's API
// identity is that key and no other (plan 037 P-a).
//
// An identity-file error from any layer below (the SDK checks the file again,
// at its own time of use) comes back as the one typed refusal,
// *config.IdentityFileError named for the entry, so a caller tells it apart by
// its type, never by the words of a message that can hold a path.
//
// An unusable issued certificate (*sdkbootstrap.UnusableCertificateError)
// comes back with entryKey, which the caller decides it against; every other
// error comes back with "".
//
// A bundle in any mode but mtls (absent, a 0.9.x server's token, anything
// else), or an mtls bundle that also carries a bearer token or token id, is
// refused here as a version mismatch (*bundleModeError), before any caller
// reads it: this client enrols client certificates only.
func bootstrapEntryCredential(entry, host string, sshPort int, identityFile string) (res sdk.Credential, entryKey string, err error) {
	if entryKey, err = config.IdentityFileKey(entry, identityFile); err != nil {
		return sdk.Credential{}, "", err
	}
	res, err = bootstrapCredentialFn(host, sshPort, identityFile, "control", "cli")
	if named, ok := config.NameIdentityFileError(entry, err); ok {
		return sdk.Credential{}, "", named
	}
	var unusable *sdkbootstrap.UnusableCertificateError
	if errors.As(err, &unusable) {
		// An mtls bundle whose certificate cannot be used: the caller decides
		// it as an unusable issuance, against the identity it enrolled with,
		// so the key learned above goes with it (a client that still holds a
		// certificate for that key keeps it).
		return sdk.Credential{}, entryKey, err
	}
	if err != nil {
		return sdk.Credential{}, "", err
	}
	if res.Bundle.AuthMode != sdk.AuthModeMTLS {
		return sdk.Credential{}, "", &bundleModeError{mode: res.Bundle.AuthMode}
	}
	if res.Bundle.Token != "" || res.Bundle.TokenID != "" {
		return sdk.Credential{}, "", &bundleModeError{mode: res.Bundle.AuthMode, carriesToken: true}
	}
	return res, entryKey, nil
}

// bundleModeError refuses a bootstrap bundle whose auth_mode is not mtls, or
// that carries a bearer token or token id beside it: the server and this
// client are versions apart (a server older than 0.10.0 issues a bearer token,
// which this client does not use). Nothing from the bundle is read, written or
// presented. Callers return it as it is, by type, before any classification
// of the bootstrap's outcome.
type bundleModeError struct {
	mode         string
	carriesToken bool // an mtls bundle that also carried a token or token_id
}

func (e *bundleModeError) Error() string {
	shown := config.AuthModeShown(e.mode)
	if e.carriesToken {
		shown += " with a bearer token"
	}
	return fmt.Sprintf("the server answered the bootstrap with a credential this client does not use (%s): "+
		"the server and client versions do not match; this client enrols client certificates only "+
		"(auth.mode: mtls, shed-server 0.10.0 or later)", shown)
}

// asBundleModeError reports whether err is a *bundleModeError.
func asBundleModeError(err error) bool {
	var bm *bundleModeError
	return errors.As(err, &bm)
}

// bootstrapParams is the SDK request the CLI's bootstrap sends: the server's
// SSH endpoint, the shed known_hosts as the pin, and the entry's identity file.
func bootstrapParams(host string, sshPort int, identityFile, scope, clientKind string) sdkbootstrap.Params {
	return sdkbootstrap.Params{
		Host:           host,
		Port:           sshPort,
		KnownHostsPath: config.GetKnownHostsPath(),
		Scope:          scope,
		ClientKind:     clientKind,
		IdentityFile:   identityFile,
	}
}

// bootstrapServerCredential mints a control credential over the server's
// reserved `_bootstrap` SSH channel and returns it. The server's SSH host key
// must already be pinned in known_hosts (the trust decision stays with
// confirmHostKey, run earlier in `server add`); ssh enforces that pin via
// StrictHostKeyChecking=yes. The shared sdk/bootstrap helper owns the argv,
// timeout, and error classification so the CLI and the desktop app's broker
// reach a server identically.
//
// RunCredential (not Run) is used unconditionally: it submits a CSR, which an
// mtls-mode server signs. A server that answers in another mode is refused by
// bootstrapEntryCredential.
func bootstrapServerCredential(host string, sshPort int, identityFile, scope, clientKind string) (sdk.Credential, error) {
	return sdkbootstrap.RunCredential(context.Background(), bootstrapParams(host, sshPort, identityFile, scope, clientKind))
}
