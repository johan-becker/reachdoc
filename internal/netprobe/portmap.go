package netprobe

import (
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Automatic port mapping is three protocols that answer the same question.
//
// NAT-PMP (RFC 6886) and PCP (RFC 6887) are two-datagram exchanges with the
// default gateway; UPnP IGD is SSDP discovery followed by SOAP over HTTP.
// reachdoc only ever issues the read-only operations of each: NAT-PMP's
// external-address request, PCP's ANNOUNCE, and UPnP's GetExternalIPAddress
// and GetSpecificPortMappingEntry. None of them changes anything on the
// router, which is the whole point -- a diagnostic that silently opens a port
// is not a diagnostic.
const (
	// natpmpPort is the port both NAT-PMP and PCP listen on.
	natpmpPort = 5351
	// ssdpAddr is the SSDP multicast group and port.
	ssdpAddr = "239.255.255.250:1900"
	// ssdpMX is the number of seconds a responder may wait before answering.
	ssdpMX = 2

	deviceIGD1    = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
	serviceWANIP  = "urn:schemas-upnp-org:service:WANIPConnection:1"
	serviceWANPPP = "urn:schemas-upnp-org:service:WANPPPConnection:1"
	serviceWANIP2 = "urn:schemas-upnp-org:service:WANIPConnection:2"
)

// natpmpResult explains a NAT-PMP or PCP result code. Code 2 is the
// interesting one: the router speaks the protocol and has it switched off.
func natpmpResult(code uint16) string {
	switch code {
	case 0:
		return ""
	case 1:
		return "the router supports a different NAT-PMP version"
	case 2:
		return "the router refused: NAT-PMP is switched off in its configuration"
	case 3:
		return "the router reported a network failure; it may not have an internet connection yet"
	case 4:
		return "the router is out of mapping resources"
	case 5:
		return "the router does not support this operation"
	default:
		return fmt.Sprintf("the router answered result code %d", code)
	}
}

// EncodeNATPMPExternalAddrRequest builds the two-byte NAT-PMP request for the
// external address (RFC 6886 section 3.2): version 0, opcode 0.
func EncodeNATPMPExternalAddrRequest() []byte { return []byte{0, 0} }

// ErrShortDatagram is returned when a reply is too short to be the message it
// claims to be.
var ErrShortDatagram = errors.New("the reply is too short to be a valid answer")

// ParseNATPMPExternalAddr reads a NAT-PMP external-address response (RFC 6886
// section 3.2): version 0, opcode 128, a result code, the seconds since the
// router's epoch, and the external IPv4 address.
func ParseNATPMPExternalAddr(b []byte) (netip.Addr, error) {
	if len(b) < 12 {
		return netip.Addr{}, ErrShortDatagram
	}
	if b[0] != 0 {
		return netip.Addr{}, fmt.Errorf("NAT-PMP version %d is not version 0", b[0])
	}
	if b[1] != 128 {
		return netip.Addr{}, fmt.Errorf("NAT-PMP opcode %d is not the external-address response", b[1])
	}
	if code := binary.BigEndian.Uint16(b[2:4]); code != 0 {
		return netip.Addr{}, errors.New(natpmpResult(code))
	}
	return netip.AddrFrom4([4]byte{b[8], b[9], b[10], b[11]}), nil
}

// EncodePCPAnnounce builds a PCP ANNOUNCE request (RFC 6887 section 7.1):
// version 2, opcode 0, a zero lifetime, and the client's own address in
// IPv4-mapped form. ANNOUNCE asks the server to identify itself and creates
// nothing.
func EncodePCPAnnounce(client netip.Addr) []byte {
	msg := make([]byte, 24)
	msg[0] = 2 // version
	msg[1] = 0 // request, opcode ANNOUNCE
	// Bytes 2-3 are reserved, 4-7 are the requested lifetime, both zero.
	copy(msg[8:24], pcpClientAddr(client))
	return msg
}

// pcpClientAddr renders an address in the 16-byte form PCP uses: IPv6 as it
// is, IPv4 mapped into ::ffff:0:0/96.
func pcpClientAddr(a netip.Addr) []byte {
	out := make([]byte, 16)
	if !a.IsValid() {
		return out
	}
	if a.Is4() {
		a = netip.AddrFrom16(a.As16())
	}
	as16 := a.As16()
	copy(out, as16[:])
	return out
}

// PCPResponse is a decoded PCP reply header.
type PCPResponse struct {
	Version byte
	Opcode  byte
	Result  byte
	// Lifetime is the lifetime the server assigned, in seconds.
	Lifetime uint32
	// Epoch is the server's uptime counter, which is what proves the answer
	// came from a PCP server rather than from something echoing bytes back.
	Epoch uint32
}

// PCP result codes reachdoc distinguishes. Everything else is reported by
// number.
const (
	pcpSuccess           = 0
	pcpUnsupportedVer    = 1
	pcpNotAuthorized     = 2
	pcpUnsupportedOpcode = 4
)

// ParsePCPResponse reads the 24-byte PCP response header (RFC 6887 section 7.2).
func ParsePCPResponse(b []byte) (PCPResponse, error) {
	if len(b) < 24 {
		return PCPResponse{}, ErrShortDatagram
	}
	if b[1]&0x80 == 0 {
		return PCPResponse{}, errors.New("the PCP message is a request, not a response")
	}
	return PCPResponse{
		Version:  b[0],
		Opcode:   b[1] &^ 0x80,
		Result:   b[3],
		Lifetime: binary.BigEndian.Uint32(b[4:8]),
		Epoch:    binary.BigEndian.Uint32(b[8:12]),
	}, nil
}

// Describe explains a PCP result code in the words the report uses.
func (r PCPResponse) Describe() string {
	switch r.Result {
	case pcpSuccess:
		return ""
	case pcpUnsupportedVer:
		return "the router speaks a different PCP version"
	case pcpNotAuthorized:
		return "the router refused: PCP is switched off in its configuration"
	case pcpUnsupportedOpcode:
		return "the router does not support this operation"
	default:
		return fmt.Sprintf("the router answered PCP result code %d", r.Result)
	}
}

// EncodeSSDPSearch builds an SSDP M-SEARCH datagram for a search target.
func EncodeSSDPSearch(target string, mx int) []byte {
	if mx < 1 {
		mx = 1
	}
	return []byte(strings.Join([]string{
		"M-SEARCH * HTTP/1.1",
		"HOST: " + ssdpAddr,
		`MAN: "ssdp:discover"`,
		"MX: " + strconv.Itoa(mx),
		"ST: " + target,
		"USER-AGENT: " + UserAgent,
		"", "",
	}, "\r\n"))
}

// SSDPResponse is the part of an SSDP reply reachdoc uses.
type SSDPResponse struct {
	Location string
	ST       string
	Server   string
	USN      string
}

// ParseSSDPResponse reads an SSDP HTTP/1.1 200 OK reply. Header names are
// case-insensitive and routers disagree about the casing, so they are folded.
func ParseSSDPResponse(b []byte) (SSDPResponse, error) {
	text := string(b)
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return SSDPResponse{}, ErrShortDatagram
	}
	status := strings.TrimSpace(lines[0])
	if !strings.HasPrefix(strings.ToUpper(status), "HTTP/1.1 200") {
		return SSDPResponse{}, fmt.Errorf("the SSDP reply begins %q rather than with 200 OK", truncate(status, 40))
	}
	var out SSDPResponse
	for _, line := range lines[1:] {
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.ToUpper(strings.TrimSpace(name)) {
		case "LOCATION":
			out.Location = value
		case "ST":
			out.ST = value
		case "SERVER":
			out.Server = value
		case "USN":
			out.USN = value
		}
	}
	if out.Location == "" {
		return out, errors.New("the SSDP reply has no LOCATION header")
	}
	return out, nil
}

// upnpService is one service entry of a UPnP device description.
type upnpService struct {
	ServiceType string `xml:"serviceType"`
	ControlURL  string `xml:"controlURL"`
}

// upnpDevice is a device entry. It nests: an InternetGatewayDevice contains a
// WANDevice, which contains a WANConnectionDevice, which is where the service
// that matters lives.
type upnpDevice struct {
	DeviceType   string        `xml:"deviceType"`
	FriendlyName string        `xml:"friendlyName"`
	Services     []upnpService `xml:"serviceList>service"`
	Devices      []upnpDevice  `xml:"deviceList>device"`
}

type upnpRoot struct {
	XMLName xml.Name   `xml:"root"`
	URLBase string     `xml:"URLBase"`
	Device  upnpDevice `xml:"device"`
}

// UPnPConnection is the connection service of an InternetGatewayDevice, with
// its control URL already made absolute.
type UPnPConnection struct {
	FriendlyName string
	ServiceType  string
	ControlURL   string
}

// wanServices are the service types that can answer GetExternalIPAddress and
// GetSpecificPortMappingEntry, most capable first.
var wanServices = []string{serviceWANIP2, serviceWANIP, serviceWANPPP}

// ParseUPnPDeviceDescription finds the WAN connection service in a UPnP device
// description and resolves its control URL against the description's own URL.
//
// The service is nested two devices deep and the control URL is usually
// relative, which is why this is worth a function of its own.
func ParseUPnPDeviceDescription(doc []byte, location string) (UPnPConnection, error) {
	var root upnpRoot
	if err := xml.Unmarshal(doc, &root); err != nil {
		return UPnPConnection{}, fmt.Errorf("the device description is not valid XML: %w", err)
	}
	base := location
	if root.URLBase != "" {
		base = root.URLBase
	}
	baseURL, err := url.Parse(base)
	if err != nil {
		return UPnPConnection{}, fmt.Errorf("cannot parse the device description URL %q: %w", base, err)
	}

	for _, want := range wanServices {
		if conn, ok := findUPnPService(root.Device, want, root.Device.FriendlyName); ok {
			ref, err := url.Parse(strings.TrimSpace(conn.ControlURL))
			if err != nil {
				return UPnPConnection{}, fmt.Errorf("cannot parse the control URL %q: %w", conn.ControlURL, err)
			}
			conn.ControlURL = baseURL.ResolveReference(ref).String()
			return conn, nil
		}
	}
	return UPnPConnection{}, errors.New("the device description has no WAN connection service")
}

func findUPnPService(dev upnpDevice, want, name string) (UPnPConnection, bool) {
	if dev.FriendlyName != "" {
		name = dev.FriendlyName
	}
	for _, svc := range dev.Services {
		if strings.EqualFold(strings.TrimSpace(svc.ServiceType), want) && strings.TrimSpace(svc.ControlURL) != "" {
			return UPnPConnection{FriendlyName: name, ServiceType: svc.ServiceType, ControlURL: svc.ControlURL}, true
		}
	}
	for _, child := range dev.Devices {
		if conn, ok := findUPnPService(child, want, name); ok {
			return conn, true
		}
	}
	return UPnPConnection{}, false
}

// EncodeSOAP builds a UPnP SOAP request body. Arguments are name/value pairs
// in the order the action expects them.
func EncodeSOAP(serviceType, action string, args [][2]string) []byte {
	b := &strings.Builder{}
	b.WriteString(`<?xml version="1.0"?>`)
	b.WriteString(`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>`)
	fmt.Fprintf(b, `<u:%s xmlns:u="%s">`, action, xmlEscape(serviceType))
	for _, arg := range args {
		fmt.Fprintf(b, "<%s>%s</%s>", arg[0], xmlEscape(arg[1]), arg[0])
	}
	fmt.Fprintf(b, `</u:%s></s:Body></s:Envelope>`, action)
	return []byte(b.String())
}

func xmlEscape(s string) string {
	b := &strings.Builder{}
	_ = xml.EscapeText(b, []byte(s))
	return b.String()
}

// UPnPError is a SOAP fault carrying a UPnP error code. Code 714 is the one
// that matters: the router speaks UPnP and has no mapping for the port asked
// about, which is a fixable situation rather than a broken one.
type UPnPError struct {
	Code        int
	Description string
}

func (e *UPnPError) Error() string {
	if e.Description == "" {
		return fmt.Sprintf("the router answered UPnP error %d", e.Code)
	}
	return fmt.Sprintf("the router answered UPnP error %d (%s)", e.Code, e.Description)
}

// UPnPNoSuchEntry is the UPnP error code for "there is no such mapping".
const UPnPNoSuchEntry = 714

// ParseSOAPResponse reads the arguments out of a SOAP response body, or
// returns the fault the router reported.
func ParseSOAPResponse(body []byte, action string) (map[string]string, error) {
	if fault, ok := parseSOAPFault(body); ok {
		return nil, fault
	}
	dec := xml.NewDecoder(strings.NewReader(string(body)))
	want := action + "Response"
	out := map[string]string{}
	inside := false
	var current string
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch {
			case strings.EqualFold(t.Name.Local, want):
				inside = true
			case inside:
				current = t.Name.Local
				out[current] = ""
			}
		case xml.CharData:
			if inside && current != "" {
				out[current] += string(t)
			}
		case xml.EndElement:
			switch {
			case strings.EqualFold(t.Name.Local, want):
				inside = false
			case inside && strings.EqualFold(t.Name.Local, current):
				out[current] = strings.TrimSpace(out[current])
				current = ""
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the router's answer contains no %s", want)
	}
	return out, nil
}

func parseSOAPFault(body []byte) (*UPnPError, bool) {
	var envelope struct {
		Fault struct {
			String string `xml:"faultstring"`
			Detail struct {
				Error struct {
					Code        int    `xml:"errorCode"`
					Description string `xml:"errorDescription"`
				} `xml:"UPnPError"`
			} `xml:"detail"`
		} `xml:"Body>Fault"`
	}
	if err := xml.Unmarshal(body, &envelope); err != nil {
		return nil, false
	}
	code := envelope.Fault.Detail.Error.Code
	if code == 0 && envelope.Fault.String == "" {
		return nil, false
	}
	return &UPnPError{Code: code, Description: firstNonEmpty(envelope.Fault.Detail.Error.Description, envelope.Fault.String)}, true
}

// ParsePortMappingEntry turns the arguments of GetSpecificPortMappingEntry or
// GetGenericPortMappingEntry into a mapping.
func ParsePortMappingEntry(args map[string]string, externalPort int, proto string) PortMapping {
	m := PortMapping{
		Protocol:     strings.ToUpper(firstNonEmpty(args["NewProtocol"], proto)),
		ExternalPort: externalPort,
		Description:  args["NewPortMappingDescription"],
		Enabled:      args["NewEnabled"] != "0",
	}
	if p, err := strconv.Atoi(strings.TrimSpace(args["NewExternalPort"])); err == nil && p > 0 {
		m.ExternalPort = p
	}
	if p, err := strconv.Atoi(strings.TrimSpace(args["NewInternalPort"])); err == nil {
		m.InternalPort = p
	}
	if a, err := netip.ParseAddr(strings.TrimSpace(args["NewInternalClient"])); err == nil {
		m.InternalAddr = a.Unmap()
	}
	if d, err := strconv.Atoi(strings.TrimSpace(args["NewLeaseDuration"])); err == nil && d > 0 {
		m.Lifetime = time.Duration(d) * time.Second
	}
	return m
}

// String renders a mapping the way the report prints it.
func (m PortMapping) String() string {
	internal := m.InternalAddr.String()
	if !m.InternalAddr.IsValid() {
		internal = "an unnamed host"
	}
	s := fmt.Sprintf("%s port %d -> %s port %d", strings.ToUpper(m.Protocol), m.ExternalPort, internal, m.InternalPort)
	if m.Description != "" {
		s += fmt.Sprintf(" (%s)", m.Description)
	}
	if m.Lifetime > 0 {
		s += fmt.Sprintf(", expires in %s", m.Lifetime.Round(time.Second))
	}
	if !m.Enabled {
		s += ", disabled"
	}
	return s
}

// SystemPortMapper is the production PortMapper: NAT-PMP and PCP over UDP to
// the default gateway, UPnP over SSDP and SOAP.
type SystemPortMapper struct {
	Exchange PacketExchanger
	HTTP     HTTPDoer
	// Source resolves this host's own address on the route to the gateway,
	// which is what a PCP ANNOUNCE has to carry. Without one the field goes
	// out empty rather than wrong.
	Source  SourceAddrer
	Timeout time.Duration
}

// NewSystemPortMapper wires a port mapper. The HTTP client must not follow
// redirects and must not use a proxy; the caller in cmd/reachdoc supplies one.
func NewSystemPortMapper(http HTTPDoer, timeout time.Duration) *SystemPortMapper {
	return &SystemPortMapper{
		Exchange: UDPExchanger{Timeout: timeout},
		HTTP:     http,
		Source:   UDPSourceAddr{},
		Timeout:  timeout,
	}
}

func (s *SystemPortMapper) Discover(ctx context.Context, gateways []Gateway, port int, proto string) ([]PortMapSupport, error) {
	if s.Exchange == nil && s.HTTP == nil {
		return nil, ErrNotSupported
	}
	var out []PortMapSupport
	if s.Exchange != nil {
		// UPnP goes first because it is the only one of the three that can list
		// an existing mapping, which is the answer this whole check exists to
		// produce. Asked last, it got whatever the other two left of the
		// budget -- and a router that ignores UDP 5351 leaves nothing, so the
		// one protocol most consumer routers actually speak was never asked.
		if upnp, ok := s.upnp(ctx, port, proto); ok {
			out = append(out, upnp)
		}
		for _, gw := range gateways {
			addr := gw.Addr.Unmap().WithZone("")
			if !addr.Is4() {
				// NAT-PMP is IPv4-only, and PCP over IPv6 is about a firewall
				// rather than a translation, which the IPv6 steps cover.
				continue
			}
			out = append(out, s.natpmp(ctx, addr))
			out = append(out, s.pcp(ctx, addr))
		}
	}
	if len(out) == 0 {
		return nil, ErrNotSupported
	}
	return out, nil
}

// natpmpBackoff is the retransmission schedule for NAT-PMP and PCP.
//
// RFC 6886 section 3.1 asks for a 250 ms first timeout, doubled on every
// retry, rather than one long wait, and the reason shows up on any router that
// ignores UDP 5351: it says nothing at all, so a single five-second shot burns
// five seconds to learn nothing and leaves none of the step's budget for the
// protocol that can actually answer the question.
var natpmpBackoff = []time.Duration{
	250 * time.Millisecond,
	500 * time.Millisecond,
	time.Second,
}

// fromAddr keeps only the datagrams one address sent.
//
// A UDP socket accepts a datagram from anybody, and both NAT-PMP and PCP live
// on a port any program on the LAN can write to. A spoofed reply that fails to
// parse used to be enough to mark the protocol available, which reports a
// mapping protocol the router does not speak.
//
// A datagram whose source the exchanger did not report is kept: only a test
// double leaves it empty, and refusing it would mean refusing every reply.
func fromAddr(replies []Datagram, addr netip.Addr) []Datagram {
	out := make([]Datagram, 0, len(replies))
	for _, reply := range replies {
		if !reply.From.Addr().IsValid() || reply.From.Addr().Unmap() == addr.Unmap() {
			out = append(out, reply)
		}
	}
	return out
}

// urlHostIs reports whether a URL names one address as its host. The port is
// free: a router serves its description on whatever port it likes.
//
// A URL that names something other than an address literal is refused. Real
// IGDs put their own address in LOCATION, and resolving a name here would let
// the answering device choose which host reachdoc talks to.
func urlHostIs(raw string, addr netip.Addr) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return false
	}
	return host.Unmap() == addr.Unmap()
}

// searchTimeout bounds the SSDP search. Responders may wait up to ssdpMX
// seconds before answering, so it can never be shorter than that.
func (s *SystemPortMapper) searchTimeout() time.Duration {
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	if min := ssdpMX * time.Second; timeout < min {
		return min
	}
	return timeout
}

// exchangeGateway sends one read-only request to the gateway's mapping port,
// retransmitting on the schedule above until something answers.
func (s *SystemPortMapper) exchangeGateway(ctx context.Context, gw netip.Addr, payload []byte) ([]Datagram, error) {
	addr := netip.AddrPortFrom(gw, natpmpPort).String()
	var err error
	for _, attempt := range natpmpBackoff {
		if ctx.Err() != nil {
			break
		}
		if s.Timeout > 0 && attempt > s.Timeout {
			// Never wait longer for one datagram than the caller's per-operation
			// budget: --timeout is what the user asked for.
			attempt = s.Timeout
		}
		actx, cancel := context.WithTimeout(ctx, attempt)
		var replies []Datagram
		replies, err = s.Exchange.Exchange(actx, "udp4", addr, payload, 1)
		cancel()
		if replies = fromAddr(replies, gw); err == nil && len(replies) > 0 {
			return replies, nil
		}
	}
	if err == nil {
		err = fmt.Errorf("no answer from %s", addr)
	}
	return nil, err
}

func (s *SystemPortMapper) natpmp(ctx context.Context, gw netip.Addr) PortMapSupport {
	sup := PortMapSupport{Service: PortMapNATPMP, Router: gw.String()}
	replies, err := s.exchangeGateway(ctx, gw, EncodeNATPMPExternalAddrRequest())
	if err != nil || len(replies) == 0 {
		sup.Notes = append(sup.Notes, "The gateway did not answer NAT-PMP.")
		if err != nil {
			sup.Err = err.Error()
		}
		return sup
	}
	addr, err := ParseNATPMPExternalAddr(replies[0].Data)
	if err != nil {
		sup.Available = true
		sup.Refused = strings.Contains(err.Error(), "switched off")
		sup.Err = err.Error()
		return sup
	}
	sup.Available = true
	sup.ExternalIP = addr
	sup.Notes = append(sup.Notes, "NAT-PMP cannot list existing mappings; only UPnP can.")
	return sup
}

// clientAddr is the address a PCP ANNOUNCE has to carry: this host's own
// source address on the route to the gateway (RFC 6887 section 7.1), never the
// gateway's. A server that validates the field answers ADDRESS_MISMATCH to
// anything else, which reads from here as a router that has PCP broken when in
// fact it works.
func (s *SystemPortMapper) clientAddr(ctx context.Context, gw netip.Addr) netip.Addr {
	if s.Source == nil {
		return netip.Addr{}
	}
	addr, err := s.Source.SourceAddr(ctx, netip.AddrPortFrom(gw, natpmpPort))
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap().WithZone("")
}

func (s *SystemPortMapper) pcp(ctx context.Context, gw netip.Addr) PortMapSupport {
	sup := PortMapSupport{Service: PortMapPCP, Router: gw.String()}
	replies, err := s.exchangeGateway(ctx, gw, EncodePCPAnnounce(s.clientAddr(ctx, gw)))
	if err != nil || len(replies) == 0 {
		sup.Notes = append(sup.Notes, "The gateway did not answer PCP.")
		if err != nil {
			sup.Err = err.Error()
		}
		return sup
	}
	resp, err := ParsePCPResponse(replies[0].Data)
	if err != nil {
		sup.Err = err.Error()
		return sup
	}
	sup.Available = true
	sup.Refused = resp.Result == pcpNotAuthorized
	if why := resp.Describe(); why != "" {
		sup.Err = why
	}
	sup.Notes = append(sup.Notes, "PCP cannot list existing mappings; only UPnP can.")
	return sup
}

// upnp runs the whole UPnP conversation: discover, read the description, ask
// for the external address, then ask whether a mapping for this port exists.
func (s *SystemPortMapper) upnp(ctx context.Context, port int, proto string) (PortMapSupport, bool) {
	sup := PortMapSupport{Service: PortMapUPnP}
	// The search is bounded on its own, so that a network where nothing answers
	// multicast cannot spend the budget the gateway probes still need.
	sctx, cancel := context.WithTimeout(ctx, s.searchTimeout())
	replies, err := s.Exchange.Exchange(sctx, "udp4", ssdpAddr, EncodeSSDPSearch(deviceIGD1, ssdpMX), 4)
	cancel()
	if err != nil || len(replies) == 0 {
		return sup, false
	}
	// M-SEARCH is unauthenticated multicast, so anything on the LAN can answer
	// first. The device that answered is the only device its LOCATION may name:
	// without that test a compromised IoT gadget can point reachdoc's GET and
	// its SOAP POST at any host and port it likes, and have its own
	// friendlyName printed as "the router identifies itself as".
	var found SSDPResponse
	var source netip.Addr
	elsewhere := 0
	for _, reply := range replies {
		resp, perr := ParseSSDPResponse(reply.Data)
		if perr != nil {
			continue
		}
		from := reply.From.Addr()
		if !from.IsValid() {
			// The exchanger did not report a source; only a test double does
			// that, and there is nothing to compare against.
			found = resp
			break
		}
		if !urlHostIs(resp.Location, from) {
			elsewhere++
			continue
		}
		found, source = resp, from.Unmap()
		break
	}
	if found.Location == "" {
		if elsewhere > 0 {
			sup.Notes = append(sup.Notes, fmt.Sprintf("%d SSDP answer(s) pointed their description at a host other than the one that sent them, and were ignored.", elsewhere))
			sup.Err = "no UPnP device on this network answered for itself"
			return sup, true
		}
		return sup, false
	}
	sup.Available = true
	sup.Router = found.Location
	if s.HTTP == nil {
		sup.Err = "no HTTP client was configured to read the device description"
		return sup, true
	}

	doc, err := s.get(ctx, found.Location)
	if err != nil {
		sup.Err = err.Error()
		return sup, true
	}
	conn, err := ParseUPnPDeviceDescription(doc, found.Location)
	if err != nil {
		sup.Err = err.Error()
		return sup, true
	}
	if source.IsValid() && !urlHostIs(conn.ControlURL, source) {
		// The control URL is resolved against the description's own URL or
		// against a <URLBase> inside it, so a description can send the SOAP
		// POST anywhere at all -- a loopback admin port, a metadata service,
		// another machine on the LAN.
		sup.Err = fmt.Sprintf("the device description at %s puts its control URL on another host, so reachdoc asked it nothing", found.Location)
		return sup, true
	}
	if conn.FriendlyName != "" {
		sup.Notes = append(sup.Notes, "The router identifies itself as "+conn.FriendlyName+".")
	}
	sup.TableReadable = true

	if args, err := s.soap(ctx, conn, "GetExternalIPAddress", nil); err == nil {
		if a, perr := netip.ParseAddr(strings.TrimSpace(args["NewExternalIPAddress"])); perr == nil {
			sup.ExternalIP = a.Unmap()
		}
	}

	args, err := s.soap(ctx, conn, "GetSpecificPortMappingEntry", [][2]string{
		{"NewRemoteHost", ""},
		{"NewExternalPort", strconv.Itoa(port)},
		{"NewProtocol", strings.ToUpper(proto)},
	})
	switch {
	case err == nil:
		m := ParsePortMappingEntry(args, port, proto)
		sup.Mapping = &m
		sup.Mappings = append(sup.Mappings, m)
	case isNoSuchEntry(err):
		// The router speaks UPnP and holds no mapping for this port. That is
		// the fixable case, and it is reported as an absence rather than as an
		// error.
	default:
		sup.Err = err.Error()
	}
	return sup, true
}

func isNoSuchEntry(err error) bool {
	var upnpErr *UPnPError
	return errors.As(err, &upnpErr) && upnpErr.Code == UPnPNoSuchEntry
}

func (s *SystemPortMapper) get(ctx context.Context, target string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("the router answered HTTP %d for its device description", resp.StatusCode)
	}
	return readLimited(resp.Body, maxUPnPBody)
}

// maxUPnPBody caps how much of a router's answer is read. Device descriptions
// are a few kilobytes; anything larger is a misconfigured web server.
const maxUPnPBody = 64 * 1024

func (s *SystemPortMapper) soap(ctx context.Context, conn UPnPConnection, action string, args [][2]string) (map[string]string, error) {
	body := EncodeSOAP(conn.ServiceType, action, args)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, conn.ControlURL, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", `"`+conn.ServiceType+"#"+action+`"`)
	req.Header.Set("User-Agent", UserAgent)
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	answer, err := readLimited(resp.Body, maxUPnPBody)
	if err != nil {
		return nil, err
	}
	// A SOAP fault comes back as HTTP 500 with the error code in the body, so
	// the body is parsed before the status is judged.
	parsed, perr := ParseSOAPResponse(answer, action)
	if perr != nil {
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return nil, fmt.Errorf("the router answered HTTP %d to %s: %w", resp.StatusCode, action, perr)
		}
		return nil, perr
	}
	return parsed, nil
}

// UDPExchanger is the production PacketExchanger.
type UDPExchanger struct {
	Timeout time.Duration
}

func (u UDPExchanger) Exchange(ctx context.Context, network, addr string, payload []byte, maxReplies int) ([]Datagram, error) {
	dst, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, fmt.Errorf("cannot parse %q as an address and port: %w", addr, err)
	}
	if maxReplies < 1 {
		maxReplies = 1
	}
	var lc net.ListenConfig
	conn, err := lc.ListenPacket(ctx, network, ":0")
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	deadline := time.Now().Add(u.Timeout)
	if u.Timeout <= 0 {
		deadline = time.Now().Add(2 * time.Second)
	}
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if _, err := conn.WriteTo(payload, net.UDPAddrFromAddrPort(dst)); err != nil {
		return nil, err
	}

	var out []Datagram
	buf := make([]byte, 2048)
	for len(out) < maxReplies {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			break
		}
		data := make([]byte, n)
		copy(data, buf[:n])
		entry := Datagram{Data: data}
		if ua, ok := from.(*net.UDPAddr); ok {
			if a, ok := netip.AddrFromSlice(ua.IP); ok {
				entry.From = netip.AddrPortFrom(a.Unmap(), uint16(ua.Port))
			}
		}
		out = append(out, entry)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no answer from %s", addr)
	}
	return out, nil
}
