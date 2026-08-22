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
		LocalListener(),        // 1. is anything listening, and on which interface
		LocalFirewall(),        // 2. does this host let the port in
		HostInterfaces(),       // 3. what addresses does this host have
		LANReachability(),      // 4. can the service be reached on its own LAN address
		DefaultGateway(),       // 5. is there a router, and does it answer
		NATAndCGNAT(),          // 6. how many translations, and is the carrier one of them
		PublicIP(),             // 7. what does the internet see
		ExternalReachability(), // 8. can the outside actually connect (opt-in)
		DNS(),                  // 9. does the name point at that address
		TLSCertificate(),       // 10. will a client accept the certificate
		HTTP(),                 // 11. what does the service finally answer
		DualStack(),            // 12. does IPv6 agree with what DNS promises
	}
}
