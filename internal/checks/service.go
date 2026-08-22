package checks

import (
	"context"
	"fmt"
)

// ServicePreset reports what reachdoc knows about the service being
// diagnosed, and is the first step for a reason: it says what the rest of the
// run is about, and it carries the things that break this particular service
// once every packet already arrives.
//
// The chain answers "can a packet get there". A preset answers the question
// that comes next every single time -- the service answered the packet and
// refused the request -- which is not a network problem at all and looks
// exactly like one.
func ServicePreset() Check {
	return New("service", "Service preset", runServicePreset)
}

func runServicePreset(_ context.Context, env *Env) Result {
	preset := env.Preset
	if preset == nil {
		return skip("No service preset was named.").
			withDetail("Pass --preset nextcloud, jellyfin, immich, home-assistant, plex, vaultwarden, gitea or minecraft to have reachdoc use that service's default port and name the failures peculiar to it. --list-presets shows them all.")
	}

	res := Result{Facts: map[string]any{
		"preset":       preset.Name,
		"ports":        preset.Ports,
		"scheme":       preset.Scheme,
		"tls_expected": preset.TLSExpected,
	}}
	res = res.withDetail(preset.Summary + ".")
	res = res.withDetail(fmt.Sprintf("Default port(s): %s, spoken as %s.", preset.PortList(), preset.Scheme))
	for _, g := range preset.Gotchas {
		res = res.withDetail("- " + g)
	}
	if preset.Docs != "" {
		res = res.withDetail("Upstream documentation: " + preset.Docs)
	}
	// The fix lines are carried on a passing result on purpose: the report
	// prints them under the verdict when nothing in the chain is broken, which
	// is exactly when the service's own configuration is the remaining suspect.
	res = res.withFix(preset.Fix...)

	port := env.Target.Port
	switch {
	case !preset.Covers(port):
		res.Status = StatusWarn
		res.Summary = fmt.Sprintf("%s is being diagnosed on port %d, which is not one of its defaults (%s).", preset.Name, port, preset.PortList())
		res = res.withDetail("That is fine if you moved it deliberately. It is worth a second look if you did not, because a port nobody is listening on fails at the very first step and everything after it is noise.")
		return res

	case preset.TLSExpected && env.Target.Scheme == "http":
		res.Status = StatusWarn
		res.Summary = fmt.Sprintf("%s is normally published over TLS, and this run is diagnosing plain HTTP on port %d.", preset.Name, port)
		res = res.withDetail("The certificate and HTTP steps below will test the plain-text path, which is not the one clients use. Anything they report about TLS is therefore about nothing.")
		res = res.withFix(fmt.Sprintf("Diagnose the address clients actually use: reachdoc --preset %s https://%s", preset.Name, env.Target.Host))
		return res

	default:
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("Diagnosing %s on port %d.", preset.Name, port)
		return res
	}
}
