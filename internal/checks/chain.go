package checks

// Chain returns the diagnostic chain in the order a packet travels: from the
// process on this machine outwards to the public internet, and then back in
// through name resolution, TLS and HTTP.
//
// The order is the design. Each step assumes the ones before it worked, so the
// first failure is the real cause and everything after it would only produce
// noise -- which is why the runner stops there unless told otherwise.
func Chain() []Check {
	return []Check{
		ServicePreset(),        // 0. what is being diagnosed, and what breaks it
		LocalListener(),        // 1. is anything listening, and on which interface
		LocalFirewall(),        // 2. does this host let the port in
		HostInterfaces(),       // 3. what addresses does this host have
		IPv6Firewall(),         // 4. and does the other ruleset let the port in
		LANReachability(),      // 5. can the service be reached on its own LAN address
		DefaultGateway(),       // 6. is there a router, and does it answer
		PathMTUAndMSS(),        // 7. how big may a packet be on the way out
		NATAndCGNAT(),          // 8. how many translations, and is the carrier one of them
		PortMappingDiscovery(), // 9. does the router forward this port already
		PublicIP(),             // 10. what does the internet see
		ExternalReachability(), // 11. can the outside actually connect (opt-in)
		HairpinNAT(),           // 12. does the LAN reach the line's own public address
		DNS(),                  // 13. does the name point at that address
		ProxiedName(),          // 14. or does it point into a CDN, changing what follows
		TLSCertificate(),       // 15. will a client accept the certificate
		HTTP(),                 // 16. what does the service finally answer
		DualStack(),            // 17. does IPv6 agree with what DNS promises
	}
}
