package gatecred

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// The guest install (plan 045 G6, P11, A5, A11, A12): the shed's CA in the
// guest's system store and six variables that point other trust stores at
// it, written by one idempotent script run as root through the agent
// (sudo, as vmutil.WithMountParents does). The certificate goes on the
// script's standard input, read from fd 0 (the guest cannot reopen
// /dev/stdin). Files are written to a temporary file in the same directory
// and renamed, so a symlink at the destination is replaced, never
// followed; update-ca-certificates runs only when the certificate changed.
// Nothing restarts Docker (P11): a container trusts the CA only after a
// Docker restart, which the docs say.

// InstallTimeout bounds one install.
const InstallTimeout = 30 * time.Second

// maxInstallOutput bounds what the install may print (it prints nothing;
// its output is never read or logged).
const maxInstallOutput = 4096

// maxCertBytes bounds the certificate the script reads from fd 0.
const maxCertBytes = 65536

// CertPath and EnvPath are where the install writes.
const (
	CertPath = "/usr/local/share/ca-certificates/shed-gate.crt"
	EnvPath  = "/etc/environment.d/60-shed-gate.conf"
)

// EnvVars are the six variables (S0's tool survey): each points a trust
// store that ignores the system's at it, or at the CA itself.
var EnvVars = []string{
	"SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
	"REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt",
	"NODE_EXTRA_CA_CERTS=" + CertPath,
	"AWS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt",
	"CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE=/etc/ssl/certs/ca-certificates.crt",
	"DENO_TLS_CA_STORE=system",
}

// BundlePath is the system bundle update-ca-certificates writes.
const BundlePath = "/etc/ssl/certs/ca-certificates.crt"

// installScript is the script; its paths are fixed, and it takes no
// argument.
//
// A destination is removed (rm never follows a symlink, nor a symlink to a
// directory) before the temporary file is renamed onto it, so mv never
// moves into a directory a symlink points at. update-ca-certificates runs
// when the certificate changed, or when the bundle lacks it (a run that
// wrote the certificate but whose update failed is repaired by the next):
// the certificate's first base64 line holds its random serial.
var installScript = `set -eu
umask 022
crt=` + CertPath + `
envf=` + EnvPath + `
bundle=` + BundlePath + `
d=$(dirname "$crt")
envd=$(dirname "$envf")
mkdir -p "$d" "$envd"
tc=$(mktemp "$d/.shed-gate.XXXXXX")
te=$(mktemp "$envd/.shed-gate.XXXXXX")
trap 'rm -f "$tc" "$te"' EXIT
head -c ` + fmt.Sprint(maxCertBytes) + ` <&0 > "$tc"
grep -q -- '-----BEGIN CERTIFICATE-----' "$tc"
cat > "$te" <<'SHEDGATEVARS'
` + strings.Join(EnvVars, "\n") + `
SHEDGATEVARS
chmod 0644 "$tc" "$te"
update=0
if [ -L "$crt" ] || [ ! -f "$crt" ] || ! cmp -s "$tc" "$crt"; then rm -f "$crt"; mv -f "$tc" "$crt"; update=1; fi
if [ -L "$envf" ] || [ ! -f "$envf" ] || ! cmp -s "$te" "$envf"; then rm -f "$envf"; mv -f "$te" "$envf"; fi
line=$(sed -n 2p "$crt")
if [ -z "$line" ] || [ ! -f "$bundle" ] || ! grep -qF -- "$line" "$bundle"; then update=1; fi
if [ "$update" = 1 ]; then update-ca-certificates >/dev/null 2>&1; fi
exit 0
`

// InstallArgv is the install's command: the script as root, through sudo.
func InstallArgv() []string {
	return []string{"sudo", "-n", "sh", "-c", installScript, "shed-gate-install"}
}

// InstallScript is the script alone (tests run it under sh with its paths
// moved into a temporary root).
func InstallScript() string { return installScript }

// Runner runs a command in the guest (delivery.Agent's Run;
// vmutil.AgentClient): it returns the exit code, a non-zero exit is not an
// error.
type Runner interface {
	Run(ctx context.Context, argv []string, stdin io.Reader, stdout io.Writer, maxOutput int) (exitCode int, err error)
}

// ErrInstall is every failed install's error: a fixed message (the guest's
// output is never read).
var ErrInstall = errors.New("the gate's CA could not be installed in the guest")

// Install runs the install in the guest with cert on its standard input,
// within InstallTimeout (or ctx's own deadline, if sooner). Only the exit
// status is read.
func Install(ctx context.Context, r Runner, cert string) error {
	if r == nil || cert == "" {
		return ErrInstall
	}
	ctx, cancel := context.WithTimeout(ctx, InstallTimeout)
	defer cancel()
	code, err := r.Run(ctx, InstallArgv(), strings.NewReader(cert), io.Discard, maxInstallOutput)
	if err != nil {
		return ErrInstall
	}
	if code != 0 {
		return fmt.Errorf("%w (exit %d)", ErrInstall, code)
	}
	return nil
}
