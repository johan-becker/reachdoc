package netprobe

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// scriptedExchanger answers UDP exchanges from a table keyed by destination,
// and records every datagram it was asked to send. Recording matters as much
// as answering here: the tests below prove reachdoc never sends a datagram
// that would change a router's configuration.
type scriptedExchanger struct {
	replies map[string][][]byte
	errs    map[string]error

	sent []exchangeCall
}

type exchangeCall struct {
	network string
	addr    string
	payload []byte
}

func (s *scriptedExchanger) Exchange(_ context.Context, network, addr string, payload []byte, maxReplies int) ([]Datagram, error) {
	s.sent = append(s.sent, exchangeCall{network: network, addr: addr, payload: append([]byte(nil), payload...)})
	if err, ok := s.errs[addr]; ok {
		return nil, err
	}
	var out []Datagram
	for _, reply := range s.replies[addr] {
		if len(out) >= maxReplies {
			break
		}
		out = append(out, Datagram{Data: reply})
	}
	if len(out) == 0 {
		return nil, ErrShortDatagram
	}
	return out, nil
}

// natpmpReply builds the twelve bytes a router answers an external-address
// request with (RFC 6886 section 3.2).
func natpmpReply(result uint16, epoch uint32, addr string) []byte {
	msg := []byte{0, 128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(msg[2:4], result)
	binary.BigEndian.PutUint32(msg[4:8], epoch)
	if addr != "" {
		v4 := netip.MustParseAddr(addr).As4()
		copy(msg[8:12], v4[:])
	}
	return msg
}

// pcpReply builds the twenty-four byte PCP response header (RFC 6887 7.2).
func pcpReply(opcode, result byte, lifetime, epoch uint32) []byte {
	msg := make([]byte, 24)
	msg[0] = 2
	msg[1] = opcode | 0x80
	msg[3] = result
	binary.BigEndian.PutUint32(msg[4:8], lifetime)
	binary.BigEndian.PutUint32(msg[8:12], epoch)
	return msg
}

func TestEncodeNATPMPExternalAddrRequest(t *testing.T) {
	got := EncodeNATPMPExternalAddrRequest()
	if len(got) != 2 || got[0] != 0 || got[1] != 0 {
		t.Fatalf("request = % x, want 00 00 (version 0, opcode 0)", got)
	}
}

func TestParseNATPMPExternalAddr(t *testing.T) {
	tests := []struct {
		name    string
		msg     []byte
		want    string
		wantErr string
	}{
		{name: "an ordinary answer", msg: natpmpReply(0, 4242, "45.83.12.9"), want: "45.83.12.9"},
		{name: "a carrier-grade address", msg: natpmpReply(0, 1, "100.72.4.9"), want: "100.72.4.9"},
		{name: "nat-pmp switched off", msg: natpmpReply(2, 0, ""), wantErr: "switched off"},
		{name: "the router has no internet yet", msg: natpmpReply(3, 0, ""), wantErr: "network failure"},
		{name: "an unsupported version", msg: []byte{9, 128, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4}, wantErr: "not version 0"},
		{name: "a reply to another opcode", msg: []byte{0, 129, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4}, wantErr: "external-address response"},
		{name: "a truncated datagram", msg: []byte{0, 128, 0, 0}, wantErr: "too short"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseNATPMPExternalAddr(tc.msg)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want one mentioning %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseNATPMPExternalAddr: %v", err)
			}
			if got.String() != tc.want {
				t.Errorf("address = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestEncodePCPAnnounceIsAReadOnlyRequest(t *testing.T) {
	msg := EncodePCPAnnounce(netip.MustParseAddr("192.168.1.50"))
	if len(msg) != 24 {
		t.Fatalf("PCP request is %d bytes, want 24", len(msg))
	}
	if msg[0] != 2 {
		t.Errorf("version = %d, want 2", msg[0])
	}
	if msg[1] != 0 {
		t.Errorf("opcode byte = %d, want 0 (ANNOUNCE request)", msg[1])
	}
	if lifetime := binary.BigEndian.Uint32(msg[4:8]); lifetime != 0 {
		t.Errorf("lifetime = %d, want 0: a non-zero lifetime would ask the router to create something", lifetime)
	}
	want := netip.AddrFrom16(netip.MustParseAddr("192.168.1.50").As16()).As16()
	if got := ([16]byte)(msg[8:24]); got != want {
		t.Errorf("client address = % x, want the IPv4-mapped form % x", got, want)
	}
}

func TestParsePCPResponse(t *testing.T) {
	tests := []struct {
		name     string
		msg      []byte
		want     PCPResponse
		wantErr  string
		wantWhy  string
		wantOKay bool
	}{
		{name: "a successful announce", msg: pcpReply(0, 0, 0, 900), want: PCPResponse{Version: 2, Result: 0, Epoch: 900}, wantOKay: true},
		{name: "pcp switched off", msg: pcpReply(0, 2, 0, 0), wantWhy: "switched off"},
		{name: "a request, not a response", msg: make([]byte, 24), wantErr: "is a request"},
		{name: "a truncated datagram", msg: []byte{2, 128}, wantErr: "too short"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePCPResponse(tc.msg)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want one mentioning %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParsePCPResponse: %v", err)
			}
			if tc.wantOKay && got.Describe() != "" {
				t.Errorf("Describe() = %q, want an empty string for a success", got.Describe())
			}
			if tc.wantWhy != "" && !strings.Contains(got.Describe(), tc.wantWhy) {
				t.Errorf("Describe() = %q, want one mentioning %q", got.Describe(), tc.wantWhy)
			}
			if tc.want.Epoch != 0 && got.Epoch != tc.want.Epoch {
				t.Errorf("epoch = %d, want %d", got.Epoch, tc.want.Epoch)
			}
		})
	}
}

func TestEncodeSSDPSearch(t *testing.T) {
	got := string(EncodeSSDPSearch(deviceIGD1, 2))
	for _, want := range []string{
		"M-SEARCH * HTTP/1.1\r\n",
		"HOST: 239.255.255.250:1900\r\n",
		`MAN: "ssdp:discover"`,
		"MX: 2\r\n",
		"ST: " + deviceIGD1 + "\r\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the M-SEARCH does not contain %q\n---\n%s", want, got)
		}
	}
	if !strings.HasSuffix(got, "\r\n\r\n") {
		t.Error("an SSDP request has to end with a blank line")
	}
}

// A real reply from a consumer router, with the header casing routers actually
// use rather than the casing the specification suggests.
const ssdpRouterReply = "HTTP/1.1 200 OK\r\n" +
	"CACHE-CONTROL: max-age=120\r\n" +
	"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n" +
	"USN: uuid:75802409-bccb-40e7-8e6c-fa095ecce13e::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n" +
	"EXT:\r\n" +
	"Server: FRITZ!Box 7590 UPnP/1.0 AVM FRITZ!Box\r\n" +
	"Location: http://192.168.1.1:49000/igddesc.xml\r\n" +
	"\r\n"

func TestParseSSDPResponse(t *testing.T) {
	got, err := ParseSSDPResponse([]byte(ssdpRouterReply))
	if err != nil {
		t.Fatalf("ParseSSDPResponse: %v", err)
	}
	if got.Location != "http://192.168.1.1:49000/igddesc.xml" {
		t.Errorf("location = %q", got.Location)
	}
	if !strings.Contains(got.Server, "FRITZ!Box") {
		t.Errorf("server = %q", got.Server)
	}
	if got.ST != deviceIGD1 {
		t.Errorf("search target = %q", got.ST)
	}
}

func TestParseSSDPResponseRejectsWhatIsNotOne(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantErr string
	}{
		{name: "a notify rather than a reply", body: "NOTIFY * HTTP/1.1\r\nLocation: http://x/\r\n\r\n", wantErr: "rather than with 200 OK"},
		{name: "an error status", body: "HTTP/1.1 404 Not Found\r\n\r\n", wantErr: "rather than with 200 OK"},
		{name: "no location", body: "HTTP/1.1 200 OK\r\nST: x\r\n\r\n", wantErr: "no LOCATION header"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseSSDPResponse([]byte(tc.body)); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want one mentioning %q", err, tc.wantErr)
			}
		})
	}
}

// igdDescription is the shape every IGD device description has: the service
// that matters is two devices deep and its control URL is relative.
const igdDescription = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <specVersion><major>1</major><minor>0</minor></specVersion>
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>FRITZ!Box 7590</friendlyName>
    <serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
        <controlURL>/igdupnp/control/Layer3Forwarding</controlURL>
      </service>
    </serviceList>
    <deviceList>
      <device>
        <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
        <deviceList>
          <device>
            <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
            <serviceList>
              <service>
                <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
                <controlURL>/igdupnp/control/WANIPConn1</controlURL>
              </service>
            </serviceList>
          </device>
        </deviceList>
      </device>
    </deviceList>
  </device>
</root>`

func TestParseUPnPDeviceDescriptionFindsTheNestedService(t *testing.T) {
	conn, err := ParseUPnPDeviceDescription([]byte(igdDescription), "http://192.168.1.1:49000/igddesc.xml")
	if err != nil {
		t.Fatalf("ParseUPnPDeviceDescription: %v", err)
	}
	if conn.ServiceType != serviceWANIP {
		t.Errorf("service type = %q, want %q", conn.ServiceType, serviceWANIP)
	}
	if want := "http://192.168.1.1:49000/igdupnp/control/WANIPConn1"; conn.ControlURL != want {
		t.Errorf("control URL = %q, want %q: a relative control URL has to be resolved against the description's own URL", conn.ControlURL, want)
	}
	if conn.FriendlyName != "FRITZ!Box 7590" {
		t.Errorf("friendly name = %q", conn.FriendlyName)
	}
}

func TestParseUPnPDeviceDescriptionHonoursURLBase(t *testing.T) {
	doc := strings.Replace(igdDescription,
		"<specVersion>", "<URLBase>http://10.0.0.1:5000/</URLBase><specVersion>", 1)
	conn, err := ParseUPnPDeviceDescription([]byte(doc), "http://192.168.1.1:49000/igddesc.xml")
	if err != nil {
		t.Fatalf("ParseUPnPDeviceDescription: %v", err)
	}
	if want := "http://10.0.0.1:5000/igdupnp/control/WANIPConn1"; conn.ControlURL != want {
		t.Errorf("control URL = %q, want %q", conn.ControlURL, want)
	}
}

func TestParseUPnPDeviceDescriptionWithoutAWANService(t *testing.T) {
	doc := strings.ReplaceAll(igdDescription, serviceWANIP, "urn:schemas-upnp-org:service:WANEthernetLinkConfig:1")
	if _, err := ParseUPnPDeviceDescription([]byte(doc), "http://192.168.1.1/d.xml"); err == nil ||
		!strings.Contains(err.Error(), "no WAN connection service") {
		t.Fatalf("error = %v, want one mentioning a missing WAN connection service", err)
	}
}

func TestEncodeSOAP(t *testing.T) {
	got := string(EncodeSOAP(serviceWANIP, "GetSpecificPortMappingEntry", [][2]string{
		{"NewRemoteHost", ""},
		{"NewExternalPort", "8096"},
		{"NewProtocol", "TCP"},
	}))
	for _, want := range []string{
		`<u:GetSpecificPortMappingEntry xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">`,
		"<NewExternalPort>8096</NewExternalPort>",
		"<NewProtocol>TCP</NewProtocol>",
		"</u:GetSpecificPortMappingEntry>",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the SOAP body does not contain %q\n---\n%s", want, got)
		}
	}
}

const soapMappingResponse = `<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
 <s:Body>
  <u:GetSpecificPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
   <NewInternalPort>8096</NewInternalPort>
   <NewInternalClient>192.168.1.50</NewInternalClient>
   <NewEnabled>1</NewEnabled>
   <NewPortMappingDescription>jellyfin</NewPortMappingDescription>
   <NewLeaseDuration>0</NewLeaseDuration>
  </u:GetSpecificPortMappingEntryResponse>
 </s:Body>
</s:Envelope>`

const soapNoSuchEntry = `<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
 <s:Body>
  <s:Fault>
   <faultcode>s:Client</faultcode>
   <faultstring>UPnPError</faultstring>
   <detail>
    <UPnPError xmlns="urn:schemas-upnp-org:control-1-0">
     <errorCode>714</errorCode>
     <errorDescription>NoSuchEntryInArray</errorDescription>
    </UPnPError>
   </detail>
  </s:Fault>
 </s:Body>
</s:Envelope>`

func TestParseSOAPResponse(t *testing.T) {
	args, err := ParseSOAPResponse([]byte(soapMappingResponse), "GetSpecificPortMappingEntry")
	if err != nil {
		t.Fatalf("ParseSOAPResponse: %v", err)
	}
	want := map[string]string{
		"NewInternalPort":           "8096",
		"NewInternalClient":         "192.168.1.50",
		"NewEnabled":                "1",
		"NewPortMappingDescription": "jellyfin",
		"NewLeaseDuration":          "0",
	}
	for k, v := range want {
		if args[k] != v {
			t.Errorf("%s = %q, want %q", k, args[k], v)
		}
	}
}

func TestParseSOAPResponseReportsAFault(t *testing.T) {
	_, err := ParseSOAPResponse([]byte(soapNoSuchEntry), "GetSpecificPortMappingEntry")
	if err == nil {
		t.Fatal("a SOAP fault has to be reported as an error")
	}
	var upnpErr *UPnPError
	if !asUPnPError(err, &upnpErr) {
		t.Fatalf("error is %T, want *UPnPError", err)
	}
	if upnpErr.Code != UPnPNoSuchEntry {
		t.Errorf("code = %d, want %d", upnpErr.Code, UPnPNoSuchEntry)
	}
	if !strings.Contains(upnpErr.Error(), "714") {
		t.Errorf("the message does not carry the code: %s", upnpErr)
	}
}

func TestParsePortMappingEntry(t *testing.T) {
	args, err := ParseSOAPResponse([]byte(soapMappingResponse), "GetSpecificPortMappingEntry")
	if err != nil {
		t.Fatalf("ParseSOAPResponse: %v", err)
	}
	m := ParsePortMappingEntry(args, 8096, "tcp")
	if m.ExternalPort != 8096 || m.InternalPort != 8096 {
		t.Errorf("ports = %d -> %d, want 8096 -> 8096", m.ExternalPort, m.InternalPort)
	}
	if m.InternalAddr.String() != "192.168.1.50" {
		t.Errorf("internal client = %s", m.InternalAddr)
	}
	if !m.Enabled {
		t.Error("the mapping reports NewEnabled 1, so it is enabled")
	}
	if !strings.Contains(m.String(), "jellyfin") || !strings.Contains(m.String(), "192.168.1.50") {
		t.Errorf("String() = %q", m.String())
	}
}

func TestParsePortMappingEntryOnADisabledLeasedMapping(t *testing.T) {
	m := ParsePortMappingEntry(map[string]string{
		"NewInternalPort":   "8920",
		"NewInternalClient": "192.168.1.51",
		"NewEnabled":        "0",
		"NewLeaseDuration":  "3600",
		"NewProtocol":       "udp",
	}, 8920, "tcp")
	if m.Enabled {
		t.Error("NewEnabled 0 means the mapping is disabled")
	}
	if m.Lifetime != time.Hour {
		t.Errorf("lifetime = %s, want 1h", m.Lifetime)
	}
	if !strings.Contains(m.String(), "disabled") || !strings.Contains(m.String(), "UDP") {
		t.Errorf("String() = %q", m.String())
	}
}

// routerDoer answers the router's HTTP endpoints, building a fresh body for
// every request -- the control URL is called more than once, and a response
// body can only be read once. It records every SOAPAction it was asked for,
// which is what proves reachdoc never issues a write.
type routerDoer struct {
	bodies map[string]string
	status map[string]int

	actions []string
	urls    []string
}

func (d *routerDoer) Do(req *http.Request) (*http.Response, error) {
	target := req.URL.String()
	d.urls = append(d.urls, target)
	if action := req.Header.Get("SOAPAction"); action != "" {
		d.actions = append(d.actions, action)
	}
	body, ok := d.bodies[target]
	if !ok {
		return nil, fmt.Errorf("no response registered for %s", target)
	}
	status := d.status[target]
	if status == 0 {
		status = http.StatusOK
	}
	return &http.Response{StatusCode: status, Body: nopBody(body), Header: http.Header{}, Request: req}, nil
}

// upnpMapper wires a port mapper against recorded bytes: SSDP and the two UDP
// protocols through a scripted exchanger, the description and the SOAP calls
// through a recording HTTP client.
func upnpMapper(t *testing.T, soapBody string, soapStatus int) (*SystemPortMapper, *scriptedExchanger, *routerDoer) {
	t.Helper()
	const control = "http://192.168.1.1:49000/igdupnp/control/WANIPConn1"
	ex := &scriptedExchanger{replies: map[string][][]byte{
		"192.168.1.1:5351": {natpmpReply(0, 4242, "45.83.12.9")},
		ssdpAddr:           {[]byte(ssdpRouterReply)},
	}}
	doer := &routerDoer{
		bodies: map[string]string{
			"http://192.168.1.1:49000/igddesc.xml": igdDescription,
			control:                                soapBody,
		},
		status: map[string]int{control: soapStatus},
	}
	return &SystemPortMapper{Exchange: ex, HTTP: doer, Timeout: time.Second}, ex, doer
}

func TestSystemPortMapperReportsAnExistingMapping(t *testing.T) {
	mapper, _, _ := upnpMapper(t, soapMappingResponse, 200)
	got, err := mapper.Discover(context.Background(), []Gateway{{Addr: netip.MustParseAddr("192.168.1.1"), Interface: "enp3s0"}}, 8096, "tcp")
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	byService := map[PortMapService]PortMapSupport{}
	for _, sup := range got {
		byService[sup.Service] = sup
	}

	natpmp, ok := byService[PortMapNATPMP]
	if !ok || !natpmp.Available {
		t.Fatalf("NAT-PMP support = %+v, want available", natpmp)
	}
	if natpmp.ExternalIP.String() != "45.83.12.9" {
		t.Errorf("NAT-PMP external address = %s, want 45.83.12.9", natpmp.ExternalIP)
	}

	upnp, ok := byService[PortMapUPnP]
	if !ok || !upnp.Available {
		t.Fatalf("UPnP support = %+v, want available", upnp)
	}
	if upnp.Mapping == nil {
		t.Fatal("UPnP reported no mapping for port 8096, but the router answered with one")
	}
	if upnp.Mapping.InternalAddr.String() != "192.168.1.50" || upnp.Mapping.InternalPort != 8096 {
		t.Errorf("mapping = %s, want 8096 -> 192.168.1.50:8096", upnp.Mapping)
	}
	if !upnp.TableReadable {
		t.Error("UPnP can read the mapping table, so TableReadable must be true")
	}
}

func TestSystemPortMapperReportsAMissingMapping(t *testing.T) {
	// This is the situation the check exists for: the router advertises UPnP,
	// answers happily, and simply holds no mapping for the port.
	mapper, _, _ := upnpMapper(t, soapNoSuchEntry, 500)
	got, err := mapper.Discover(context.Background(), []Gateway{{Addr: netip.MustParseAddr("192.168.1.1")}}, 8096, "tcp")
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	for _, sup := range got {
		if sup.Service != PortMapUPnP {
			continue
		}
		if !sup.Available {
			t.Fatal("the router answered SSDP, so UPnP is available")
		}
		if sup.Mapping != nil {
			t.Errorf("mapping = %s, want none", sup.Mapping)
		}
		if sup.Err != "" {
			t.Errorf("a missing mapping is an absence, not an error, got %q", sup.Err)
		}
		return
	}
	t.Fatal("no UPnP result at all")
}

func TestSystemPortMapperReportsARouterThatRefuses(t *testing.T) {
	ex := &scriptedExchanger{replies: map[string][][]byte{
		"192.168.1.1:5351": {natpmpReply(2, 0, "")},
	}}
	mapper := &SystemPortMapper{Exchange: ex, Timeout: time.Second}
	got, err := mapper.Discover(context.Background(), []Gateway{{Addr: netip.MustParseAddr("192.168.1.1")}}, 8096, "tcp")
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	for _, sup := range got {
		if sup.Service != PortMapNATPMP {
			continue
		}
		if !sup.Available || !sup.Refused {
			t.Fatalf("support = %+v, want available and refused", sup)
		}
		return
	}
	t.Fatal("no NAT-PMP result at all")
}

// The whole safety model of this check is that it only ever reads. A mapping
// request differs from an address request by two bytes, so it is worth a test
// of its own that no datagram and no SOAP action can create, renew or delete
// anything.
func TestSystemPortMapperOnlyEverReads(t *testing.T) {
	mapper, ex, doer := upnpMapper(t, soapMappingResponse, 200)
	if _, err := mapper.Discover(context.Background(), []Gateway{{Addr: netip.MustParseAddr("192.168.1.1")}}, 8096, "tcp"); err != nil {
		t.Fatalf("Discover: %v", err)
	}

	for _, call := range ex.sent {
		switch {
		case strings.HasPrefix(call.addr, "239."):
			if !strings.HasPrefix(string(call.payload), "M-SEARCH") {
				t.Errorf("the multicast datagram is not an M-SEARCH: %q", call.payload)
			}
		case len(call.payload) == 2:
			if call.payload[1] != 0 {
				t.Errorf("NAT-PMP opcode %d is not the read-only external-address request", call.payload[1])
			}
		case len(call.payload) == 24:
			if op := call.payload[1] &^ 0x80; op != 0 {
				t.Errorf("PCP opcode %d is not ANNOUNCE; MAP and PEER change the router", op)
			}
			if lifetime := binary.BigEndian.Uint32(call.payload[4:8]); lifetime != 0 {
				t.Errorf("PCP lifetime = %d, want 0", lifetime)
			}
		default:
			t.Errorf("an unexpected %d byte datagram was sent to %s", len(call.payload), call.addr)
		}
	}

	if len(doer.urls) == 0 {
		t.Fatal("no HTTP request was made at all")
	}
	if len(doer.actions) == 0 {
		t.Fatal("no SOAP action was invoked at all")
	}
	for _, action := range doer.actions {
		for _, forbidden := range []string{"AddPortMapping", "DeletePortMapping", "AddAnyPortMapping", "ForceTermination", "RequestConnection", "SetDefaultConnectionService"} {
			if strings.Contains(action, forbidden) {
				t.Errorf("reachdoc issued %s, which changes the router", forbidden)
			}
		}
	}
}

func TestSystemPortMapperWithoutATransport(t *testing.T) {
	mapper := &SystemPortMapper{}
	if _, err := mapper.Discover(context.Background(), nil, 8096, "tcp"); err == nil {
		t.Fatal("a mapper with no transport has to report that it cannot work")
	}
}

func TestSystemPortMapperSkipsIPv6Gateways(t *testing.T) {
	ex := &scriptedExchanger{}
	mapper := &SystemPortMapper{Exchange: ex, Timeout: time.Second}
	_, _ = mapper.Discover(context.Background(), []Gateway{{Addr: netip.MustParseAddr("fe80::1"), Interface: "enp3s0"}}, 8096, "tcp")
	for _, call := range ex.sent {
		if strings.HasSuffix(call.addr, ":5351") {
			t.Errorf("NAT-PMP was tried against %s; it is an IPv4-only protocol", call.addr)
		}
	}
}

// asUPnPError is errors.As spelled out, to keep the test's intent obvious.
func asUPnPError(err error, target **UPnPError) bool {
	for err != nil {
		if e, ok := err.(*UPnPError); ok {
			*target = e
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

// silentGateway answers SSDP and never answers the gateway's mapping port,
// which is what a router with UPnP on and NAT-PMP off does. It waits for the
// deadline rather than returning, because that is the only way a UDP probe
// finds out that nothing is listening.
type silentGateway struct {
	answers map[string][][]byte

	sent []string
}

func (g *silentGateway) Exchange(ctx context.Context, _, addr string, _ []byte, maxReplies int) ([]Datagram, error) {
	g.sent = append(g.sent, addr)
	if replies, ok := g.answers[addr]; ok {
		var out []Datagram
		for _, reply := range replies {
			if len(out) >= maxReplies {
				break
			}
			out = append(out, Datagram{Data: reply})
		}
		return out, nil
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

// The three protocols share one deadline, and UPnP is the only one of them
// that can list a mapping. A gateway that ignores UDP 5351 used to spend the
// whole budget on NAT-PMP and PCP, so the protocol most consumer routers
// actually speak was never asked at all.
func TestSystemPortMapperAsksUPnPBeforeTheSilentProtocols(t *testing.T) {
	ex := &silentGateway{answers: map[string][][]byte{ssdpAddr: {[]byte(ssdpRouterReply)}}}
	doer := &routerDoer{bodies: map[string]string{
		"http://192.168.1.1:49000/igddesc.xml":                igdDescription,
		"http://192.168.1.1:49000/igdupnp/control/WANIPConn1": soapNoSuchEntry,
	}}
	mapper := &SystemPortMapper{Exchange: ex, HTTP: doer, Timeout: 5 * time.Second}

	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	got, err := mapper.Discover(ctx, []Gateway{{Addr: netip.MustParseAddr("192.168.1.1")}}, 8096, "tcp")
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	if len(ex.sent) == 0 || ex.sent[0] != ssdpAddr {
		t.Errorf("the first datagram went to %v, want the SSDP group first", ex.sent)
	}
	for _, sup := range got {
		if sup.Service != PortMapUPnP {
			continue
		}
		if !sup.Available || !sup.TableReadable {
			t.Fatalf("UPnP support = %+v, want the router's description read", sup)
		}
		return
	}
	t.Fatalf("no UPnP result at all; the silent gateway ate the whole budget: %+v", got)
}

// RFC 6886 section 3.1: 250 ms, then double it. One five-second shot at a
// gateway that says nothing is five seconds spent learning nothing.
func TestSystemPortMapperRetransmitsRatherThanWaitingOnce(t *testing.T) {
	// An SSDP answer that is not one gets the UPnP branch out of the way at
	// once, so what this measures is the gateway probes alone.
	ex := &silentGateway{answers: map[string][][]byte{ssdpAddr: {[]byte("NOTIFY * HTTP/1.1\r\n\r\n")}}}
	mapper := &SystemPortMapper{Exchange: ex, Timeout: 300 * time.Millisecond}

	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = mapper.Discover(ctx, []Gateway{{Addr: netip.MustParseAddr("192.168.1.1")}}, 8096, "tcp")
	elapsed := time.Since(started)

	var toGateway int
	for _, addr := range ex.sent {
		if addr == "192.168.1.1:5351" {
			toGateway++
		}
	}
	if toGateway != 2*len(natpmpBackoff) {
		t.Errorf("%d datagrams reached the gateway, want %d: NAT-PMP and PCP each retransmit on the backoff schedule", toGateway, 2*len(natpmpBackoff))
	}
	if elapsed > 3*time.Second {
		t.Errorf("the silent gateway took %s, want the backoff schedule rather than the whole 5s budget", elapsed)
	}
}

// staticSource is a SourceAddrer that answers with one address, and records
// what it was asked about.
type staticSource struct {
	addr netip.Addr
	err  error

	asked []netip.AddrPort
}

func (s *staticSource) SourceAddr(_ context.Context, dst netip.AddrPort) (netip.Addr, error) {
	s.asked = append(s.asked, dst)
	return s.addr, s.err
}

// RFC 6887 section 7.1 defines the ANNOUNCE client-address field as "the
// source IPv4 or IPv6 address used by the PCP client when sending this PCP
// request". Sending the gateway's address instead earns ADDRESS_MISMATCH from
// every server that validates the header, which reads from here as a router
// with PCP broken when in fact PCP works perfectly.
func TestPCPAnnounceCarriesThisHostsAddressRatherThanTheGateways(t *testing.T) {
	gw := netip.MustParseAddr("192.168.1.1")
	source := &staticSource{addr: netip.MustParseAddr("192.168.1.50")}
	ex := &scriptedExchanger{replies: map[string][][]byte{
		"192.168.1.1:5351": {pcpReply(0, 0, 0, 4242)},
	}}
	mapper := &SystemPortMapper{Exchange: ex, Source: source, Timeout: time.Second}

	if _, err := mapper.Discover(context.Background(), []Gateway{{Addr: gw}}, 8096, "tcp"); err != nil {
		t.Fatalf("Discover: %v", err)
	}

	var announce []byte
	for _, call := range ex.sent {
		if len(call.payload) == 24 {
			announce = call.payload
		}
	}
	if announce == nil {
		t.Fatal("no PCP ANNOUNCE was sent at all")
	}
	want := pcpClientAddr(netip.MustParseAddr("192.168.1.50"))
	if !bytes.Equal(announce[8:24], want) {
		t.Errorf("client address = %v, want %v (::ffff:192.168.1.50)", announce[8:24], want)
	}
	if bytes.Equal(announce[8:24], pcpClientAddr(gw)) {
		t.Error("the ANNOUNCE carries the gateway's own address, which is what ADDRESS_MISMATCH is for")
	}
	if len(source.asked) == 0 || source.asked[0].Addr() != gw {
		t.Errorf("the source address was resolved for %v, want the gateway", source.asked)
	}
}

// A host whose source address cannot be resolved sends the field empty. An
// empty field is at worst unhelpful; the gateway's address is actively wrong.
func TestPCPAnnounceLeavesTheClientAddressEmptyWhenItIsUnknown(t *testing.T) {
	gw := netip.MustParseAddr("192.168.1.1")
	ex := &scriptedExchanger{replies: map[string][][]byte{
		"192.168.1.1:5351": {pcpReply(0, 0, 0, 4242)},
	}}
	mapper := &SystemPortMapper{
		Exchange: ex,
		Source:   &staticSource{err: ErrNotSupported},
		Timeout:  time.Second,
	}

	if _, err := mapper.Discover(context.Background(), []Gateway{{Addr: gw}}, 8096, "tcp"); err != nil {
		t.Fatalf("Discover: %v", err)
	}
	for _, call := range ex.sent {
		if len(call.payload) != 24 {
			continue
		}
		if !bytes.Equal(call.payload[8:24], make([]byte, 16)) {
			t.Errorf("client address = %v, want sixteen zero bytes", call.payload[8:24])
		}
	}
}

// The production wiring has to supply the source resolver, or every PCP probe
// in the field goes out with an empty client address.
func TestNewSystemPortMapperResolvesTheClientAddress(t *testing.T) {
	if mapper := NewSystemPortMapper(nil, time.Second); mapper.Source == nil {
		t.Error("NewSystemPortMapper wired no SourceAddrer, so PCP cannot name the client")
	}
}

// sourcedExchanger answers with datagrams that carry the address they came
// from, which is what the production exchanger records and what tells a
// router's own answer apart from a neighbour's.
type sourcedExchanger struct {
	replies map[string][]Datagram

	sent []exchangeCall
}

func (s *sourcedExchanger) Exchange(_ context.Context, network, addr string, payload []byte, maxReplies int) ([]Datagram, error) {
	s.sent = append(s.sent, exchangeCall{network: network, addr: addr, payload: append([]byte(nil), payload...)})
	var out []Datagram
	for _, reply := range s.replies[addr] {
		if len(out) >= maxReplies {
			break
		}
		out = append(out, reply)
	}
	if len(out) == 0 {
		return nil, ErrShortDatagram
	}
	return out, nil
}

func datagramFrom(addr string, data []byte) Datagram {
	return Datagram{From: netip.MustParseAddrPort(addr), Data: data}
}

// M-SEARCH is unauthenticated multicast: anything on the LAN can answer first.
// Fetching whatever LOCATION it names makes reachdoc a confused deputy for a
// GET and a SOAP POST against any host and port the answering device likes.
func TestUPnPIgnoresASearchAnswerThatPointsSomewhereElse(t *testing.T) {
	const evil = "HTTP/1.1 200 OK\r\n" +
		"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n" +
		"Location: http://127.0.0.1:8080/desc.xml\r\n\r\n"
	ex := &sourcedExchanger{replies: map[string][]Datagram{
		ssdpAddr: {datagramFrom("192.168.1.77:1900", []byte(evil))},
	}}
	doer := &routerDoer{bodies: map[string]string{}}
	mapper := &SystemPortMapper{Exchange: ex, HTTP: doer, Timeout: 50 * time.Millisecond}

	got, err := mapper.Discover(context.Background(), nil, 8096, "tcp")
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(doer.urls) != 0 {
		t.Fatalf("reachdoc fetched %v on the word of a device that does not own it", doer.urls)
	}
	for _, sup := range got {
		if sup.Service != PortMapUPnP {
			continue
		}
		if sup.Available {
			t.Errorf("support = %+v, want UPnP not marked available on a spoofed answer", sup)
		}
		return
	}
	t.Fatal("the rejected answer was not reported at all")
}

// The router answering for itself is the ordinary case and has to keep working.
func TestUPnPAcceptsTheAnswerFromTheDeviceThatOwnsIt(t *testing.T) {
	const control = "http://192.168.1.1:49000/igdupnp/control/WANIPConn1"
	ex := &sourcedExchanger{replies: map[string][]Datagram{
		ssdpAddr: {datagramFrom("192.168.1.1:1900", []byte(ssdpRouterReply))},
	}}
	doer := &routerDoer{
		bodies: map[string]string{
			"http://192.168.1.1:49000/igddesc.xml": igdDescription,
			control:                                soapMappingResponse,
		},
	}
	mapper := &SystemPortMapper{Exchange: ex, HTTP: doer, Timeout: 50 * time.Millisecond}

	got, err := mapper.Discover(context.Background(), nil, 8096, "tcp")
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	for _, sup := range got {
		if sup.Service != PortMapUPnP {
			continue
		}
		if !sup.Available || sup.Mapping == nil {
			t.Fatalf("support = %+v, want the router's own answer read normally", sup)
		}
		return
	}
	t.Fatal("no UPnP result at all")
}

// <URLBase> is resolved before the control URL, so a description fetched from
// the real router can still send the SOAP POST to a metadata service or a
// loopback admin port.
func TestUPnPRefusesAControlURLOnAnotherHost(t *testing.T) {
	doc := strings.Replace(igdDescription,
		"<specVersion>", "<URLBase>http://169.254.169.254/</URLBase><specVersion>", 1)
	ex := &sourcedExchanger{replies: map[string][]Datagram{
		ssdpAddr: {datagramFrom("192.168.1.1:1900", []byte(ssdpRouterReply))},
	}}
	doer := &routerDoer{bodies: map[string]string{
		"http://192.168.1.1:49000/igddesc.xml": doc,
	}}
	mapper := &SystemPortMapper{Exchange: ex, HTTP: doer, Timeout: 50 * time.Millisecond}

	if _, err := mapper.Discover(context.Background(), nil, 8096, "tcp"); err != nil {
		t.Fatalf("Discover: %v", err)
	}
	for _, action := range doer.actions {
		t.Errorf("reachdoc issued %s against a control URL on another host", action)
	}
	for _, target := range doer.urls {
		if strings.Contains(target, "169.254.169.254") {
			t.Errorf("reachdoc fetched %s", target)
		}
	}
}

// A datagram on UDP 5351 from something that is not the gateway used to be
// enough to report NAT-PMP as available, because a reply that fails to parse
// still counted as one.
func TestGatewayProtocolsIgnoreADatagramFromSomebodyElse(t *testing.T) {
	ex := &sourcedExchanger{replies: map[string][]Datagram{
		"192.168.1.1:5351": {datagramFrom("192.168.1.77:5351", natpmpReply(0, 4242, "45.83.12.9"))},
	}}
	mapper := &SystemPortMapper{Exchange: ex, Timeout: 20 * time.Millisecond}

	got, err := mapper.Discover(context.Background(), []Gateway{{Addr: netip.MustParseAddr("192.168.1.1")}}, 8096, "tcp")
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	for _, sup := range got {
		switch sup.Service {
		case PortMapNATPMP, PortMapPCP:
			if sup.Available {
				t.Errorf("%s support = %+v, want a datagram from 192.168.1.77 ignored", sup.Service, sup)
			}
			if sup.ExternalIP.IsValid() {
				t.Errorf("%s reported an external address of %s from a spoofed datagram", sup.Service, sup.ExternalIP)
			}
		}
	}
}
