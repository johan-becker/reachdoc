package checks

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/johan-becker/reachdoc/internal/netprobe"
)

// shortTTL is the TTL below which a record can be changed and take effect
// quickly. Above it, a mistake stays cached for a long time.
const shortTTL = 3600

// DNS resolves the target name and compares the answer with the address the
// internet actually sees for this host.
func DNS() Check {
	return New("dns", "DNS", runDNS)
}

func runDNS(ctx context.Context, env *Env) Result {
	host := env.Target.Host
	if env.Target.IsIP() {
		return skip(fmt.Sprintf("The target is the address %s, so no name has to resolve.", host))
	}
	if env.Resolver == nil {
		return warn("No resolver was configured, so the name could not be looked up.")
	}

	a, aErr := lookupIP(ctx, env, env.Resolver, "ip4", host)
	aaaa, aaaaErr := lookupIP(ctx, env, env.Resolver, "ip6", host)
	chain, chainErr := lookupCNAME(ctx, env, env.Resolver, host)

	env.State.DNSA, env.State.DNSAAAA = a, aaaa

	res := Result{Facts: map[string]any{
		"host":     host,
		"resolver": env.Resolver.Name(),
		"a":        recordStrings(a),
		"aaaa":     recordStrings(aaaa),
	}}
	if len(chain) > 0 {
		res.Facts["cname_chain"] = chainStrings(chain)
	}
	res = res.withDetail(cnameDetail(chain, chainErr)...)
	res = res.withDetail(recordDetail("A", a, aErr)...)
	res = res.withDetail(recordDetail("AAAA", aaaa, aaaaErr)...)

	if notFound(aErr) && notFound(aaaaErr) {
		return res.withStatus(StatusFail, fmt.Sprintf("The name %s does not exist.", host)).
			withDetail("The resolver answered NXDOMAIN, which means no zone anywhere claims this name.").
			withFix(
				"Check the spelling, and check that the record was created in the zone you think it was.",
				"If the domain is new, the registrar may not have published the delegation yet; that can take a few hours.",
				fmt.Sprintf("Confirm with: dig +short %s A", host),
			).withErr(firstErr(aErr, aaaaErr))
	}
	if len(a) == 0 && len(aaaa) == 0 {
		summary := fmt.Sprintf("%s exists but has no A or AAAA record, so no client can find an address for it.", host)
		if aErr != nil || aaaaErr != nil {
			summary = fmt.Sprintf("The addresses for %s could not be resolved.", host)
		}
		return res.withStatus(StatusFail, summary).
			withFix(
				fmt.Sprintf("Add an A record for %s pointing at this line's public IPv4 address%s.", host, suggestAddr(env.State.PublicV4.Addr)),
				"Add an AAAA record as well if the service is meant to be reachable over IPv6.",
			).withErr(firstErr(aErr, aaaaErr))
	}

	ttl := minTTL(append(append([]netprobe.IPRecord{}, a...), aaaa...))
	if ttl >= 0 {
		res.Facts["ttl"] = ttl
	}

	// A public name resolving to a private address is either split-horizon DNS
	// or a record somebody filled in from ifconfig on the wrong machine.
	if privateOnly(a) {
		res = res.withDetail(fmt.Sprintf("Every A record for %s is a private address, so nobody outside this network can use it.", host))
	}

	res, decided := compareWithPublic(res, env, host, a, aaaa, ttl)
	if decided {
		return res
	}
	return splitHorizon(ctx, env, res, host, a)
}

// compareWithPublic is the stale-record test: does the published address still
// match the address the internet sees for this host?
func compareWithPublic(res Result, env *Env, host string, a, aaaa []netprobe.IPRecord, ttl int) (Result, bool) {
	local, known := targetIsThisHost(env)
	if known && !local {
		return res, false
	}
	expected4 := env.State.PublicV4.Addr
	expected6 := env.State.PublicV6.Addr

	if expected4.IsValid() && len(a) > 0 {
		res.Facts["matches_public_ipv4"] = containsAddr(a, expected4)
		if !containsAddr(a, expected4) {
			if provider, proxied := proxiedBy(env.proxyTable(), a); proxied {
				// A proxied name is *supposed* to point away from this line.
				// Calling that a stale record would send somebody to change a
				// record that is exactly right.
				res.Facts["proxied_by"] = provider.Name
				return res.withStatus(StatusPass, fmt.Sprintf("%s resolves into %s's address ranges rather than to this line's own address, which is what a proxied record looks like.", host, provider.Name)).
					withDetail(
						"That is not a stale record: the proxy answers on its own addresses and opens its own connection to your origin. The reverse-proxy step below explains what it means for the rest of this report.",
						ttlDetail(ttl)), true
			}
			if privateOnly(a) {
				return res.withStatus(StatusWarn, fmt.Sprintf("%s resolves to the private address %s rather than to this line's public address %s.", host, a[0].Addr, expected4)).
					withDetail(
						"From inside your network that can work, and it is what split-horizon DNS is supposed to do. From outside it cannot: private addresses are not routed on the internet.",
						"If this answer came from your router or a Pi-hole, the public zone may still be correct; check it with a public resolver.").
					withFix(
						fmt.Sprintf("Check the published record: dig +short @1.1.1.1 %s A", host),
						fmt.Sprintf("If the public zone really holds a private address, change it to %s.", expected4),
					), true
			}
			return res.withStatus(StatusFail, fmt.Sprintf("%s points at %s, but this line's public address is %s. The record is stale.", host, a[0].Addr, expected4)).
				withDetail(
					"Clients are being sent to an address that is no longer yours. Everything else can be perfectly configured and nobody will arrive.",
					ttlDetail(ttl)).
				withFix(
					fmt.Sprintf("Change the A record for %s to %s.", host, expected4),
					ttlFix(ttl),
					"If this line's address changes on its own, run a dynamic-DNS updater (ddclient, inadyn, or your registrar's API) instead of editing the record by hand.",
				), true
		}
	}

	if expected6.IsValid() && len(aaaa) > 0 {
		res.Facts["matches_public_ipv6"] = containsAddr(aaaa, expected6)
		if !containsAddr(aaaa, expected6) {
			return res.withStatus(StatusWarn, fmt.Sprintf("The AAAA record for %s points at %s, but this host's public IPv6 address is %s.", host, aaaa[0].Addr, expected6)).
				withDetail(
					"IPv6 prefixes change more often than people expect: many ISPs hand out a new prefix on every reconnect, which silently invalidates every AAAA record.",
					ttlDetail(ttl)).
				withFix(
					fmt.Sprintf("Change the AAAA record for %s to %s, or remove it if IPv6 is not meant to be used.", host, expected6),
					"An AAAA record that points nowhere is worse than none at all: clients with IPv6 try it first and wait for it to time out.",
				), true
		}
	}

	if expected4.IsValid() && len(a) > 0 {
		return res.withStatus(StatusPass, fmt.Sprintf("%s resolves to %s, which is this line's public address.", host, expected4)).
			withDetail(ttlDetail(ttl)), true
	}
	return res, false
}

// splitHorizon asks a second resolver the same question. When the two answers
// disagree, testing from inside the LAN proves nothing about the outside.
func splitHorizon(ctx context.Context, env *Env, res Result, host string, a []netprobe.IPRecord) Result {
	if env.CompareResolver == nil {
		return finishDNS(res, host, a)
	}
	res.Facts["compare_resolver"] = env.CompareResolver.Name()
	outside, err := lookupIP(ctx, env, env.CompareResolver, "ip4", host)
	if err != nil && !notFound(err) {
		return finishDNS(res, host, a).withDetail(
			fmt.Sprintf("A second opinion from %s could not be obtained (%v).", env.CompareResolver.Name(), err))
	}
	res.Facts["compare_a"] = recordStrings(outside)

	switch {
	case notFound(err) || len(outside) == 0:
		if len(a) == 0 {
			return finishDNS(res, host, a)
		}
		return res.withStatus(StatusFail, fmt.Sprintf("%s resolves here but not at %s, so the name exists only inside this network.", host, env.CompareResolver.Name())).
			withDetail(
				fmt.Sprintf("%s answers with %s; the public resolver has no address record at all.", env.Resolver.Name(), joinRecords(a)),
				"Nobody outside your network can resolve the name, so nothing else about the setup matters yet.").
			withFix(
				fmt.Sprintf("Create the record in the public zone for %s, not only in the router or Pi-hole that serves your LAN.", host),
			)
	case !sameAddrSet(a, outside):
		return res.withStatus(StatusWarn, fmt.Sprintf("%s resolves to %s here but to %s at %s: this is split-horizon DNS.", host, joinRecords(a), joinRecords(outside), env.CompareResolver.Name())).
			withDetail(
				"Two different answers for the same name is usually deliberate -- a router, a Pi-hole or an internal zone hands out the LAN address so that traffic does not have to leave the network.",
				"It also means that testing from inside the LAN proves nothing about the outside world, and that the browser on your desk is not doing what a visitor's browser does.").
			withFix(
				"Test from outside the LAN as well: a phone on mobile data is the quickest honest test.",
				"If the split is not deliberate, look for a local DNS override on the router, in a Pi-hole, or in /etc/hosts.",
			)
	}
	return finishDNS(res, host, a)
}

// finishDNS is the verdict when nothing could be compared: the records exist
// and look sane, but reachdoc has no public address to check them against.
func finishDNS(res Result, host string, a []netprobe.IPRecord) Result {
	if len(a) == 0 {
		return res.withStatus(StatusWarn, fmt.Sprintf("%s has no A record; only IPv6 clients can reach it.", host)).
			withFix("Add an A record if clients on IPv4-only networks are meant to reach the service.")
	}
	if privateOnly(a) {
		return res.withStatus(StatusWarn, fmt.Sprintf("%s resolves only to private addresses (%s).", host, joinRecords(a))).
			withDetail("Private addresses are not routed on the internet, so this name cannot work from outside the network.").
			withFix(fmt.Sprintf("Point %s at the line's public address, or use a separate name for internal clients.", host))
	}
	return res.withStatus(StatusPass, fmt.Sprintf("%s resolves to %s.", host, joinRecords(a)))
}

func lookupIP(ctx context.Context, env *Env, r netprobe.Resolver, network, host string) ([]netprobe.IPRecord, error) {
	cctx, cancel := context.WithTimeout(ctx, env.timeout())
	defer cancel()
	return r.LookupIP(cctx, network, host)
}

func lookupCNAME(ctx context.Context, env *Env, r netprobe.Resolver, host string) ([]netprobe.CNAMERecord, error) {
	cctx, cancel := context.WithTimeout(ctx, env.timeout())
	defer cancel()
	return r.LookupCNAME(cctx, host)
}

func cnameDetail(chain []netprobe.CNAMERecord, err error) []string {
	if err != nil && len(chain) == 0 {
		if notFound(err) {
			return nil
		}
		return []string{"The CNAME chain could not be followed: " + err.Error()}
	}
	out := make([]string, 0, len(chain)+2)
	for _, link := range chain {
		out = append(out, fmt.Sprintf("%s is an alias for %s%s", link.Name, link.Target, ttlSuffix(link.TTL)))
	}
	if err != nil {
		out = append(out, "The chain could not be followed to the end: "+err.Error())
	}
	if len(chain) > 3 {
		out = append(out, fmt.Sprintf("That is %d links; every one of them is another thing that can break or expire.", len(chain)))
	}
	return out
}

func recordDetail(kind string, records []netprobe.IPRecord, err error) []string {
	switch {
	case err != nil && notFound(err):
		return []string{fmt.Sprintf("%s: the name does not exist", kind)}
	case err != nil:
		return []string{fmt.Sprintf("%s: lookup failed (%v)", kind, err)}
	case len(records) == 0:
		return []string{fmt.Sprintf("%s: no record", kind)}
	}
	return []string{fmt.Sprintf("%s: %s%s", kind, joinRecords(records), ttlSuffix(records[0].TTL))}
}

func ttlDetail(ttl int) string {
	switch {
	case ttl == netprobe.TTLUnknown:
		return "The system resolver cannot report a TTL. Pass --resolver=1.1.1.1:53 to ask a server directly and see how long an answer stays cached."
	case ttl >= shortTTL:
		return fmt.Sprintf("The TTL is %s, so any change to this record takes that long to reach clients that have already looked it up.", humanTTL(ttl))
	default:
		return fmt.Sprintf("The TTL is %s, so changes propagate quickly.", humanTTL(ttl))
	}
}

func ttlFix(ttl int) string {
	if ttl >= shortTTL {
		return fmt.Sprintf("Lower the TTL to 300 seconds first, wait for the old %s TTL to expire, then change the address. Otherwise the old answer keeps being served from caches.", humanTTL(ttl))
	}
	return ""
}

func ttlSuffix(ttl int) string {
	if ttl == netprobe.TTLUnknown {
		return ""
	}
	return fmt.Sprintf(" (TTL %s)", humanTTL(ttl))
}

func humanTTL(ttl int) string {
	switch {
	case ttl < 0:
		return "unknown"
	case ttl >= 86400 && ttl%86400 == 0:
		return fmt.Sprintf("%d day(s)", ttl/86400)
	case ttl >= 3600 && ttl%3600 == 0:
		return fmt.Sprintf("%d hour(s)", ttl/3600)
	case ttl >= 60 && ttl%60 == 0:
		return fmt.Sprintf("%d minute(s)", ttl/60)
	default:
		return fmt.Sprintf("%d second(s)", ttl)
	}
}

func minTTL(records []netprobe.IPRecord) int {
	best := netprobe.TTLUnknown
	for _, r := range records {
		if r.TTL == netprobe.TTLUnknown {
			continue
		}
		if best == netprobe.TTLUnknown || r.TTL < best {
			best = r.TTL
		}
	}
	return best
}

func containsAddr(records []netprobe.IPRecord, want netip.Addr) bool {
	want = unmap(want)
	for _, r := range records {
		if unmap(r.Addr) == want {
			return true
		}
	}
	return false
}

func sameAddrSet(left, right []netprobe.IPRecord) bool {
	if len(left) != len(right) {
		return false
	}
	for _, r := range left {
		if !containsAddr(right, r.Addr) {
			return false
		}
	}
	return true
}

func privateOnly(records []netprobe.IPRecord) bool {
	if len(records) == 0 {
		return false
	}
	for _, r := range records {
		if netprobe.IsPublic(r.Addr) {
			return false
		}
	}
	return true
}

func recordStrings(records []netprobe.IPRecord) []string {
	out := make([]string, 0, len(records))
	for _, r := range records {
		out = append(out, r.Addr.String())
	}
	return out
}

func chainStrings(chain []netprobe.CNAMERecord) []string {
	out := make([]string, 0, len(chain))
	for _, link := range chain {
		out = append(out, link.Name+" -> "+link.Target)
	}
	return out
}

func joinRecords(records []netprobe.IPRecord) string {
	return joinStrings(recordStrings(records))
}

func notFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func suggestAddr(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return " (" + a.String() + ")"
}
