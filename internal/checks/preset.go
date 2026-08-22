package checks

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// Preset is what reachdoc knows about one self-hosted service: the ports it
// listens on, whether it is normally published over TLS, and the one or two
// things that break *it* specifically once the network is fine.
//
// The gotchas are the point. Everything else in reachdoc answers "can a packet
// get there"; a preset answers "and what does this particular service do with
// the packet once it arrives", which is the next question every time.
type Preset struct {
	Name    string   `json:"name"`
	Aliases []string `json:"aliases,omitempty"`
	// Ports are the service's defaults, the usual one first.
	Ports []int `json:"ports"`
	// Scheme is what the first port speaks: "http", "https" or "tcp".
	Scheme string `json:"scheme"`
	// TLSExpected says the service is normally published over TLS, whether or
	// not it terminates TLS itself.
	TLSExpected bool `json:"tls_expected"`
	// Summary is one line naming the service.
	Summary string `json:"summary"`
	// Gotchas are the service-specific failures that look like unreachability
	// and are not.
	Gotchas []string `json:"gotchas"`
	// Fix are copy-pasteable actions for those gotchas.
	Fix []string `json:"fix,omitempty"`
	// Docs is where upstream documents them.
	Docs string `json:"docs,omitempty"`
}

// Port is the preset's usual port.
func (p *Preset) Port() int {
	if p == nil || len(p.Ports) == 0 {
		return 0
	}
	return p.Ports[0]
}

// Covers reports whether a port is one of the preset's defaults.
func (p *Preset) Covers(port int) bool {
	if p == nil {
		return false
	}
	for _, candidate := range p.Ports {
		if candidate == port {
			return true
		}
	}
	return false
}

// PortsCSV renders the preset's ports for a table column, where "and" reads
// worse than a comma.
func (p *Preset) PortsCSV() string {
	if p == nil {
		return ""
	}
	out := make([]string, 0, len(p.Ports))
	for _, port := range p.Ports {
		out = append(out, strconv.Itoa(port))
	}
	return strings.Join(out, ", ")
}

// PortList renders the preset's ports for a report line.
func (p *Preset) PortList() string {
	if p == nil {
		return ""
	}
	out := make([]string, 0, len(p.Ports))
	for _, port := range p.Ports {
		out = append(out, strconv.Itoa(port))
	}
	return joinStrings(out)
}

// PresetSet is a lookup from name or alias to preset.
type PresetSet struct {
	presets []*Preset
	byName  map[string]*Preset
}

// NewPresetSet indexes presets by name and alias. Later entries win, so a
// user's own file overrides a built-in of the same name.
func NewPresetSet(presets ...*Preset) *PresetSet {
	set := &PresetSet{byName: map[string]*Preset{}}
	for _, p := range presets {
		set.Add(p)
	}
	return set
}

// Add indexes one preset, replacing any earlier one with the same name.
func (s *PresetSet) Add(p *Preset) {
	if p == nil || p.Name == "" {
		return
	}
	if existing, ok := s.byName[presetKey(p.Name)]; ok {
		for i, candidate := range s.presets {
			if candidate == existing {
				s.presets[i] = p
			}
		}
	} else {
		s.presets = append(s.presets, p)
	}
	s.byName[presetKey(p.Name)] = p
	for _, alias := range p.Aliases {
		s.byName[presetKey(alias)] = p
	}
}

// Lookup finds a preset by name or alias, case- and separator-insensitively,
// so home-assistant, home_assistant and HomeAssistant are all the same thing.
func (s *PresetSet) Lookup(name string) (*Preset, bool) {
	if s == nil {
		return nil, false
	}
	p, ok := s.byName[presetKey(name)]
	return p, ok
}

// Names lists the presets in the set, sorted.
func (s *PresetSet) Names() []string {
	if s == nil {
		return nil
	}
	out := make([]string, 0, len(s.presets))
	for _, p := range s.presets {
		out = append(out, p.Name)
	}
	sort.Strings(out)
	return out
}

// All returns the presets sorted by name, for --list-presets.
func (s *PresetSet) All() []*Preset {
	if s == nil {
		return nil
	}
	out := append([]*Preset(nil), s.presets...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func presetKey(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	return strings.NewReplacer("-", "", "_", "", " ", "", ".", "").Replace(name)
}

// LoadPresets reads a user's own presets:
//
//	{"presets": [
//	  {"name": "paperless", "ports": [8000], "scheme": "http",
//	   "summary": "Paperless-ngx document archive",
//	   "gotchas": ["PAPERLESS_URL must name the external address or every POST is rejected as CSRF."],
//	   "fix": ["Set PAPERLESS_URL=https://docs.example.com in docker-compose.yml and restart."]}
//	]}
//
// Unknown fields are rejected: a misspelled key in a file nobody reads back is
// a silent no-op.
func LoadPresets(r io.Reader) ([]*Preset, error) {
	var doc struct {
		Presets []*Preset `json:"presets"`
	}
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("cannot read the preset file: %w", err)
	}
	if len(doc.Presets) == 0 {
		return nil, fmt.Errorf("the preset file defines no presets")
	}
	for i, p := range doc.Presets {
		if strings.TrimSpace(p.Name) == "" {
			return nil, fmt.Errorf("preset %d has no name", i+1)
		}
		if len(p.Ports) == 0 {
			return nil, fmt.Errorf("preset %q lists no ports", p.Name)
		}
		for _, port := range p.Ports {
			if port < 1 || port > 65535 {
				return nil, fmt.Errorf("preset %q: port %d is out of range 1-65535", p.Name, port)
			}
		}
		switch p.Scheme {
		case "http", "https", "tcp":
		case "":
			p.Scheme = "tcp"
		default:
			return nil, fmt.Errorf("preset %q: scheme %q must be http, https or tcp", p.Name, p.Scheme)
		}
		if p.Scheme == "https" {
			p.TLSExpected = true
		}
		if len(p.Gotchas) == 0 {
			return nil, fmt.Errorf("preset %q lists no gotchas, which is the only reason a preset exists", p.Name)
		}
	}
	return doc.Presets, nil
}

// DefaultPresets returns the built-in service knowledge.
//
// Each entry earns its place by naming a failure that looks exactly like
// unreachability and is not: a service that answers the packet and then
// refuses the request.
func DefaultPresets() *PresetSet {
	return NewPresetSet(
		&Preset{
			Name:        "nextcloud",
			Ports:       []int{443, 80},
			Scheme:      "https",
			TLSExpected: true,
			Summary:     "Nextcloud, usually behind a reverse proxy that terminates TLS",
			Docs:        "https://docs.nextcloud.com/server/latest/admin_manual/configuration_server/config_sample_php_parameters.html",
			Gotchas: []string{
				"trusted_domains decides whether Nextcloud answers at all. Any Host header not in that list gets \"Access through untrusted domain\" instead of the login page, so the port is open, TLS is valid, and the service still refuses everyone. Adding a new hostname without adding it here is the single most common Nextcloud outage.",
				"overwriteprotocol has to be https when a reverse proxy terminates TLS. Without it Nextcloud writes http:// into its own links and the browser blocks them as mixed content: the page loads and nothing on it works.",
				"trusted_proxies has to list the reverse proxy's address, or every request appears to come from the proxy. The brute-force protection then locks out the whole internet after a handful of wrong passwords by one person.",
			},
			Fix: []string{
				"sudo -u www-data php occ config:system:set trusted_domains 1 --value=YOUR.HOSTNAME",
				"sudo -u www-data php occ config:system:set overwriteprotocol --value=https",
				"In config/config.php: 'trusted_proxies' => ['192.168.1.10'],  -- the proxy's address, not the client's.",
				"sudo -u www-data php occ config:system:get trusted_domains  shows what is configured now.",
			},
		},
		&Preset{
			Name:    "jellyfin",
			Ports:   []int{8096, 8920},
			Scheme:  "http",
			Summary: "Jellyfin media server: 8096 plain HTTP, 8920 its own HTTPS",
			Docs:    "https://jellyfin.org/docs/general/networking/",
			Gotchas: []string{
				"The published server URL under Dashboard > Networking has to be the address clients use from outside. When it still holds a LAN address, remote clients connect, authenticate, and are then handed a 192.168.x.x address to stream from, which they cannot reach. Playback fails while everything else works.",
				"A reverse proxy has to forward WebSocket upgrades. Without them the web client loads, the library appears, and playback never starts -- which reads as a media problem rather than a proxy one.",
				"Known proxies under Dashboard > Networking must list the reverse proxy, or Jellyfin sees every client as one address and its rate limiting treats your users as one attacker.",
			},
			Fix: []string{
				"Dashboard > Networking > Published server URLs: set the external URL, then restart Jellyfin.",
				"nginx: proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection \"upgrade\"; proxy_http_version 1.1;",
				"Docker: the container port has to be published, -p 8096:8096. Without -p the port is invisible outside the container even though the service is running.",
			},
		},
		&Preset{
			Name:    "immich",
			Ports:   []int{2283},
			Scheme:  "http",
			Summary: "Immich photo library, served from one container port",
			Docs:    "https://immich.app/docs/administration/reverse-proxy",
			Gotchas: []string{
				"The reverse proxy's upload limit is the one that bites. nginx allows 1 MB by default, so logging in works, thumbnails work, and every video upload fails with a 413 that the mobile app reports as a network error. This is the \"it works but large things do not\" failure, and it is a proxy setting rather than an Immich one.",
				"The mobile app's server endpoint has to be reachable from mobile data, not only from the LAN. An endpoint holding a LAN address works at home and fails everywhere else, which people diagnose as the app being broken.",
				"The timeline needs WebSocket upgrades through the proxy, or the app loads and never refreshes.",
			},
			Fix: []string{
				"nginx: client_max_body_size 50000M;  inside the server block, then nginx -s reload.",
				"Caddy: request_body { max_size 50GB } -- Caddy's default is unlimited, so this is only needed if it was set.",
				"Check the app's Server Endpoint from mobile data with Wi-Fi off before changing anything on the server.",
			},
		},
		&Preset{
			Name:    "home-assistant",
			Aliases: []string{"homeassistant", "hass"},
			Ports:   []int{8123},
			Scheme:  "http",
			Summary: "Home Assistant, which is unusually strict about what is in front of it",
			Docs:    "https://www.home-assistant.io/integrations/http/",
			Gotchas: []string{
				"use_x_forwarded_for and trusted_proxies both have to be set before a reverse proxy works. Without them Home Assistant answers \"400 Bad Request\" to every single request through the proxy -- not to the login, to everything -- which looks exactly like a broken service and is a two-line configuration change.",
				"Setting use_x_forwarded_for without trusted_proxies is refused outright, and Home Assistant will not start. The two go together.",
				"external_url and internal_url decide the links Home Assistant hands out for webhooks and companion apps. Wrong values break integrations long after the web interface itself works.",
			},
			Fix: []string{
				"In configuration.yaml:",
				"http:\n  use_x_forwarded_for: true\n  trusted_proxies:\n    - 192.168.1.10   # the proxy's address",
				"homeassistant:\n  external_url: \"https://home.example.com\"\n  internal_url: \"http://192.168.1.50:8123\"",
				"Then restart Home Assistant; a configuration reload is not enough for the http section.",
			},
		},
		&Preset{
			Name:    "plex",
			Ports:   []int{32400},
			Scheme:  "http",
			Summary: "Plex Media Server, which has its own opinion about remote access",
			Docs:    "https://support.plex.tv/articles/200289506-remote-access/",
			Gotchas: []string{
				"Plex has a relay of its own, so remote playback can work while the port forward is broken -- at a bandwidth cap of a few megabits, which people experience as \"it works but buffers\". A working Plex is not evidence of a working port forward.",
				"The forward has to be external 32400 to internal 32400 unless the custom access URL is set to match; Plex advertises the port it thinks it has.",
				"Settings > Remote Access has to be enabled, and it reports its own verdict there. Plex will not accept an inbound connection it does not expect even when the packet arrives.",
			},
			Fix: []string{
				"Settings > Remote Access: enable it, and read what it says about the port. It tests from Plex's own servers.",
				"If the port is not 32400, set Settings > Network > Custom server access URLs to the external URL including the port.",
				"To prove the relay is not hiding the problem, turn Remote Access off and try again from outside.",
			},
		},
		&Preset{
			Name:        "vaultwarden",
			Aliases:     []string{"bitwarden"},
			Ports:       []int{443, 80, 8080},
			Scheme:      "https",
			TLSExpected: true,
			Summary:     "Vaultwarden, which browsers refuse to run outside a secure context",
			Docs:        "https://github.com/dani-garcia/vaultwarden/wiki/Enabling-HTTPS",
			Gotchas: []string{
				"HTTPS is not optional. The web vault uses the browser's crypto APIs, which are only available in a secure context, so over plain http the page loads and the login silently fails. This is not a reachability problem and no amount of port forwarding fixes it.",
				"The DOMAIN environment variable has to be the exact external URL, scheme and all. When it is wrong, WebAuthn and passkeys fail, e-mail links point at the wrong host, and two-factor enrolment breaks -- all while the site is perfectly reachable.",
				"WebSocket notifications are served on the same port on current versions; a reverse proxy that does not forward upgrades leaves clients that never sync.",
			},
			Fix: []string{
				"Set DOMAIN=https://vault.example.com in the environment and restart the container.",
				"Serve it over TLS, from a reverse proxy or from Vaultwarden itself. A self-signed certificate is enough for the crypto APIs as long as the browser has been told to trust it.",
				"nginx: proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection \"upgrade\";",
			},
		},
		&Preset{
			Name:    "gitea",
			Aliases: []string{"forgejo"},
			Ports:   []int{3000, 22},
			Scheme:  "http",
			Summary: "Gitea or Forgejo, where the web port and the SSH port are two separate problems",
			Docs:    "https://docs.gitea.com/administration/config-cheat-sheet",
			Gotchas: []string{
				"ROOT_URL in app.ini is what Gitea puts in every clone URL, every OAuth redirect and every webhook. Left at localhost, the web interface works perfectly and every clone URL it hands out is unusable.",
				"SSH cloning uses a different port from the web interface and needs its own forward. A working web UI and a git clone that hangs is this, every time.",
				"SSH_DOMAIN and SSH_PORT have to match the forward, or the clone URLs shown in the interface name a port nobody forwarded.",
			},
			Fix: []string{
				"In app.ini, under [server]: ROOT_URL = https://git.example.com/",
				"Under [server]: SSH_DOMAIN = git.example.com and SSH_PORT = 22 (or whatever is forwarded).",
				"Then restart Gitea, and diagnose the SSH port separately: reachdoc --port 22 git.example.com",
			},
		},
		&Preset{
			Name:    "minecraft",
			Ports:   []int{25565},
			Scheme:  "tcp",
			Summary: "Minecraft: Java Edition, TCP 25565",
			Docs:    "https://minecraft.wiki/w/Server.properties",
			Gotchas: []string{
				"server-ip in server.properties has to be empty. Anything else binds the server to that one address, and a value left over from a previous machine makes the server start happily and accept nobody.",
				"A non-standard port needs an SRV record (_minecraft._tcp.example.com) or every player has to type host:port. The SRV record is what makes a bare name work.",
				"Bedrock Edition is UDP on 19132 and reachdoc cannot test it at all: nothing in the chain probes UDP. A Java server that passes here says nothing about a Bedrock one.",
			},
			Fix: []string{
				"In server.properties: server-ip=   (empty), then restart the server.",
				"SRV record: _minecraft._tcp.example.com. 300 IN SRV 0 0 25565 host.example.com.",
				"Check the server really came up: the log line is \"Done (…)! For help, type \\\"help\\\"\".",
			},
		},
	)
}
