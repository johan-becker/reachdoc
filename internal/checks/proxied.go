package checks

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/johan-becker/reachdoc/internal/netprobe"
)

// ProxiedName reports when the target's name resolves into a reverse proxy or
// CDN's address ranges rather than to this line's own address.
//
// It changes the meaning of half the report, which is why it is a step of its
// own rather than a footnote. Behind a proxy, a port probe against the
// published address measures the proxy's edge -- which answers on 80 and 443
// whether the origin is running or not -- the certificate belongs to the
// proxy, and the HTTP status may be the proxy's own error page. The address
// that has to be reachable is the origin, and DNS does not name it.
func ProxiedName() Check {
	return New("proxied_dns", "Reverse proxy or CDN", runProxiedName)
}

func runProxiedName(_ context.Context, env *Env) Result {
	host := env.Target.Host
	if env.Target.IsIP() {
		return skip(fmt.Sprintf("%s is an address rather than a name, so there is no published record to look behind.", host))
	}
	a, aaaa := env.State.DNSA, env.State.DNSAAAA
	if len(a) == 0 && len(aaaa) == 0 {
		return skip(fmt.Sprintf("%s resolved to no addresses, so there is nothing to place.", host))
	}

	table := env.proxyTable()
	provider4, proxied4 := proxiedBy(table, a)
	provider6, proxied6 := proxiedBy(table, aaaa)
	provider := provider4
	if !proxied4 {
		provider = provider6
	}

	res := Result{Facts: map[string]any{
		"proxied_ipv4": proxied4,
		"proxied_ipv6": proxied6,
	}}
	if proxied4 || proxied6 {
		res = res.withFact("provider", provider.Name)
		env.State.Proxy = provider.Name
	}

	switch {
	case !proxied4 && !proxied6:
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("%s resolves to addresses that belong to this line, not to a reverse proxy or CDN.", host)
		res = res.withDetail(
			fmt.Sprintf("None of %s is inside the published ranges of %s.", joinStrings(append(recordStrings(a), recordStrings(aaaa)...)), joinStrings(table.Names())),
			"So the rest of this report is about your own machine, which is what makes a port probe meaningful.")
		return res

	case proxied4 && proxied6, proxied4 && len(aaaa) == 0, proxied6 && len(a) == 0:
		res.Status = StatusWarn
		res.Summary = fmt.Sprintf("%s resolves into %s's address ranges, so the internet never connects to this line directly.", host, provider.Name)
		res = res.withDetail(proxiedDetail(provider, host, proxiedAddrs(proxied4, a, proxied6, aaaa), env)...)
		res.Fix = proxiedFix(provider, host, env)
		return res

	default:
		// One family goes through the proxy and the other does not. Clients
		// choose per family, so half of them get an entirely different path.
		proxiedFamily, directFamily := "A record", "AAAA record"
		if proxied6 {
			proxiedFamily, directFamily = "AAAA record", "A record"
		}
		res.Status = StatusWarn
		res.Summary = fmt.Sprintf("Only the %s for %s goes through %s; the %s points somewhere else.", proxiedFamily, host, provider.Name, directFamily)
		res = res.withDetail(append([]string{
			fmt.Sprintf("A: %s", joinStrings(recordStrings(a))),
			fmt.Sprintf("AAAA: %s", joinStrings(recordStrings(aaaa))),
			"Clients pick an address family before they connect, so some visitors reach the proxy and the rest reach whatever the other record names. The two paths have different certificates, different firewalls and different failure modes, and only one of them is being tested at a time.",
		}, proxiedDetail(provider, host, proxiedAddrs(proxied4, a, proxied6, aaaa), env)...)...)
		res.Fix = append([]string{
			"Decide which it should be, and make both records agree: either proxy both families or neither. A half-proxied name is the hardest kind of outage to reproduce, because it depends on the visitor's network.",
		}, proxiedFix(provider, host, env)...)
		return res
	}
}

func proxiedDetail(provider netprobe.ProxyProvider, host string, addrs []netip.Addr, env *Env) []string {
	detail := []string{
		fmt.Sprintf("%s answers on %s, and opens its own connection to your origin behind the scenes. Nothing about %s tells you the origin's address, and nothing you can measure against it tells you whether the origin is up.", provider.Name, joinAddrs(addrs), host),
		fmt.Sprintf("A port probe against %s is meaningless: %s answers on 443 for every one of its customers, running origin or not.", addrs[0], provider.Name),
		"That changes how the rest of this report reads. The certificate below is the proxy's, not yours. The HTTP answer below may be the proxy's own error page rather than your service's. And a DNS record pointing away from this line's public address is correct here, rather than stale.",
	}
	if provider.Note != "" {
		detail = append(detail, provider.Note)
	}
	if env.State.PublicV4.Addr.IsValid() {
		detail = append(detail, fmt.Sprintf("This line's own public address is %s. That is the address the proxy has to be able to reach, and the one the checks above are about.", env.State.PublicV4.Addr))
	}
	detail = append(detail, "reachdoc places addresses with a built-in table of published ranges. It is a snapshot: a range added after this release will not be recognised, and --proxy-ranges FILE adds your own.")
	return detail
}

func proxiedFix(provider netprobe.ProxyProvider, host string, env *Env) []string {
	origin := internalTarget(env)
	if env.State.PublicV4.Addr.IsValid() {
		origin = env.State.PublicV4.Addr.String()
	}
	fix := []string{
		fmt.Sprintf("Diagnose the origin, not the edge: run reachdoc on the machine that serves %s, against its own address and port -- reachdoc --port %d %s.", host, env.Target.Port, origin),
		fmt.Sprintf("If %s reports a 5xx of its own, that is the origin failing, not the proxy: %s", provider.Name, originErrorAdvice(provider)),
		fmt.Sprintf("If the origin's firewall only allows %s's ranges, check the list is current. A provider that adds a range locks itself out of an origin that has not updated.", provider.Name),
	}
	if provider.Note != "" {
		fix = append(fix, fmt.Sprintf("If you meant to publish your own address instead, turn the proxy off for this record. %s", provider.Note))
	}
	return fix
}

// originErrorAdvice says how one provider reports a failing origin.
//
// Cloudflare's 521, 522, 523 and 525 are Cloudflare's. Fastly, CloudFront,
// Google's load balancer and Akamai emit none of them, and neither does a
// reverse proxy somebody registered with --proxy-ranges, so quoting them under
// another provider's name is reachdoc confidently saying the wrong thing in
// the one check written to stop it doing that.
func originErrorAdvice(provider netprobe.ProxyProvider) string {
	if provider.OriginErrors != "" {
		return provider.OriginErrors
	}
	return "an edge that answers 5xx while your own logs show nothing has usually failed to reach the origin at all -- refused, timed out, or dropped by a firewall that does not allow the proxy's addresses. The provider's own status page names its codes."
}

// proxiedBy reports the provider announcing every address in a set. It insists
// on every address rather than one, because a single match in a mixed answer
// is more likely to be a coincidence in the table than a proxied name.
func proxiedBy(table *netprobe.ProxyTable, records []netprobe.IPRecord) (netprobe.ProxyProvider, bool) {
	if len(records) == 0 {
		return netprobe.ProxyProvider{}, false
	}
	var found netprobe.ProxyProvider
	for _, r := range records {
		provider, ok := table.Lookup(r.Addr)
		if !ok {
			return netprobe.ProxyProvider{}, false
		}
		if found.Name == "" {
			found = provider
		}
	}
	return found, true
}

// proxiedAddrs returns only the addresses that are actually the proxy's. A
// half-proxied name has records in both camps, and naming a direct address as
// one the provider answers on would be simply untrue.
func proxiedAddrs(proxied4 bool, a []netprobe.IPRecord, proxied6 bool, aaaa []netprobe.IPRecord) []netip.Addr {
	var sets [][]netprobe.IPRecord
	if proxied4 {
		sets = append(sets, a)
	}
	if proxied6 {
		sets = append(sets, aaaa)
	}
	var out []netip.Addr
	for _, set := range sets {
		for _, r := range set {
			out = append(out, r.Addr)
		}
	}
	return out
}
