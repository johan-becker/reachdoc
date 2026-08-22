package checks

import (
	"context"
	"strings"
	"testing"
)

func TestDefaultPresetsAreWellFormed(t *testing.T) {
	set := DefaultPresets()
	if len(set.All()) < 8 {
		t.Fatalf("only %d presets, want the eight the README names", len(set.All()))
	}
	seen := map[string]bool{}
	for _, p := range set.All() {
		t.Run(p.Name, func(t *testing.T) {
			if seen[p.Name] {
				t.Errorf("preset %q appears twice", p.Name)
			}
			seen[p.Name] = true
			if len(p.Ports) == 0 {
				t.Error("no ports")
			}
			for _, port := range p.Ports {
				if port < 1 || port > 65535 {
					t.Errorf("port %d is out of range", port)
				}
			}
			switch p.Scheme {
			case "http", "https", "tcp":
			default:
				t.Errorf("scheme %q", p.Scheme)
			}
			if p.Summary == "" {
				t.Error("no summary")
			}
			if len(p.Gotchas) == 0 {
				t.Error("no gotchas, which is the only reason a preset exists")
			}
			if len(p.Fix) == 0 {
				t.Error("gotchas with no fix: every warning here has to be actionable")
			}
			if p.Scheme == "https" && !p.TLSExpected {
				t.Error("an https preset has to expect TLS")
			}
			for _, g := range p.Gotchas {
				if len(g) < 60 {
					t.Errorf("gotcha %q is too short to explain anything", g)
				}
			}
		})
	}
}

func TestDefaultPresetsCoverTheServicesTheREADMEPromises(t *testing.T) {
	set := DefaultPresets()
	for _, name := range []string{
		"nextcloud", "jellyfin", "immich", "home-assistant",
		"plex", "vaultwarden", "gitea", "minecraft",
	} {
		if _, ok := set.Lookup(name); !ok {
			t.Errorf("--preset %s is documented and missing", name)
		}
	}
}

func TestPresetLookupIgnoresSeparatorsAndCase(t *testing.T) {
	set := DefaultPresets()
	for _, name := range []string{"home-assistant", "home_assistant", "HomeAssistant", "hass", " HASS "} {
		got, ok := set.Lookup(name)
		if !ok || got.Name != "home-assistant" {
			t.Errorf("Lookup(%q) = %v, %v", name, got, ok)
		}
	}
	if _, ok := set.Lookup("owncloud"); ok {
		t.Error("an unknown name must not resolve to anything")
	}
}

func TestLoadPresets(t *testing.T) {
	presets, err := LoadPresets(strings.NewReader(`{"presets":[
	  {"name":"paperless","aliases":["paperless-ngx"],"ports":[8000],"scheme":"http",
	   "summary":"Paperless-ngx",
	   "gotchas":["PAPERLESS_URL has to name the external address or every upload is rejected as a CSRF failure."],
	   "fix":["Set PAPERLESS_URL=https://docs.example.com and restart."]}
	]}`))
	if err != nil {
		t.Fatalf("LoadPresets: %v", err)
	}
	if len(presets) != 1 || presets[0].Name != "paperless" || presets[0].Port() != 8000 {
		t.Fatalf("presets = %+v", presets[0])
	}

	set := DefaultPresets()
	set.Add(presets[0])
	if got, ok := set.Lookup("paperless-ngx"); !ok || got.Name != "paperless" {
		t.Errorf("the alias did not resolve: %v, %v", got, ok)
	}
}

func TestLoadPresetsRejectsWhatCannotWork(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantErr string
	}{
		{name: "not JSON", body: "presets:", wantErr: "cannot read"},
		{name: "an unknown field", body: `{"preset":[]}`, wantErr: "cannot read"},
		{name: "empty", body: `{"presets":[]}`, wantErr: "defines no presets"},
		{name: "nameless", body: `{"presets":[{"ports":[80],"gotchas":["x"]}]}`, wantErr: "has no name"},
		{name: "no ports", body: `{"presets":[{"name":"x","gotchas":["y"]}]}`, wantErr: "lists no ports"},
		{name: "port out of range", body: `{"presets":[{"name":"x","ports":[70000],"gotchas":["y"]}]}`, wantErr: "out of range"},
		{name: "bad scheme", body: `{"presets":[{"name":"x","ports":[80],"scheme":"ftp","gotchas":["y"]}]}`, wantErr: "must be http, https or tcp"},
		{name: "no gotchas", body: `{"presets":[{"name":"x","ports":[80]}]}`, wantErr: "lists no gotchas"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := LoadPresets(strings.NewReader(tc.body)); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want one mentioning %q", err, tc.wantErr)
			}
		})
	}
}

func TestLoadPresetsDefaultsTheScheme(t *testing.T) {
	presets, err := LoadPresets(strings.NewReader(`{"presets":[{"name":"x","ports":[25565],"gotchas":["a gotcha long enough to be worth printing to somebody"]}]}`))
	if err != nil {
		t.Fatalf("LoadPresets: %v", err)
	}
	if presets[0].Scheme != "tcp" {
		t.Errorf("scheme = %q, want tcp", presets[0].Scheme)
	}
}

func TestPresetSetReplacesABuiltInOfTheSameName(t *testing.T) {
	set := DefaultPresets()
	before := len(set.All())
	set.Add(&Preset{Name: "jellyfin", Ports: []int{9999}, Scheme: "http", Summary: "mine", Gotchas: []string{"x"}})

	got, ok := set.Lookup("jellyfin")
	if !ok || got.Port() != 9999 {
		t.Fatalf("lookup = %+v, %v", got, ok)
	}
	if len(set.All()) != before {
		t.Errorf("the set grew to %d, want %d: replacing must not duplicate", len(set.All()), before)
	}
}

// A preset is a default, not an override. Anything the user typed wins, or
// "reachdoc --preset jellyfin host:9096" would quietly diagnose port 8096.
func TestApplyPreset(t *testing.T) {
	set := DefaultPresets()
	jellyfin, _ := set.Lookup("jellyfin")
	nextcloud, _ := set.Lookup("nextcloud")
	minecraft, _ := set.Lookup("minecraft")

	tests := []struct {
		name       string
		raw        string
		port       int
		preset     *Preset
		wantPort   int
		wantScheme string
	}{
		{name: "a bare name takes the preset's port and scheme", raw: "media.example.com", preset: jellyfin, wantPort: 8096, wantScheme: "http"},
		{name: "a bare name with an https preset", raw: "cloud.example.com", preset: nextcloud, wantPort: 443, wantScheme: "https"},
		{name: "a bare name with a tcp preset", raw: "mc.example.com", preset: minecraft, wantPort: 25565, wantScheme: "tcp"},
		{name: "an explicit port wins", raw: "media.example.com:9096", preset: jellyfin, wantPort: 9096, wantScheme: "tcp"},
		{name: "an explicit port the preset knows takes its scheme", raw: "media.example.com:8920", preset: jellyfin, wantPort: 8920, wantScheme: "http"},
		{name: "an explicit scheme keeps its own port", raw: "https://media.example.com", preset: jellyfin, wantPort: 443, wantScheme: "https"},
		{name: "--port wins over the preset", raw: "media.example.com", port: 9096, preset: jellyfin, wantPort: 9096, wantScheme: "tcp"},
		{name: "no preset changes nothing", raw: "media.example.com", preset: nil, wantPort: 443, wantScheme: "https"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			target, err := ParseTarget(tc.raw, tc.port)
			if err != nil {
				t.Fatalf("ParseTarget: %v", err)
			}
			got := ApplyPreset(target, tc.preset)
			if got.Port != tc.wantPort {
				t.Errorf("port = %d, want %d", got.Port, tc.wantPort)
			}
			if got.Scheme != tc.wantScheme {
				t.Errorf("scheme = %q, want %q", got.Scheme, tc.wantScheme)
			}
		})
	}
}

func presetEnv(t *testing.T, target, name string) *Env {
	t.Helper()
	preset, ok := DefaultPresets().Lookup(name)
	if !ok {
		t.Fatalf("no preset %q", name)
	}
	parsed, err := ParseTarget(target, 0)
	if err != nil {
		t.Fatalf("ParseTarget: %v", err)
	}
	env := testEnv(t, target)
	env.Target = ApplyPreset(parsed, preset)
	env.Preset = preset
	return env
}

func TestServicePresetCarriesTheGotchas(t *testing.T) {
	got := runServicePreset(context.Background(), presetEnv(t, "cloud.example.com", "nextcloud"))

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "nextcloud", "trusted_domains", "overwriteprotocol", "trusted_proxies")
	if len(got.Fix) == 0 {
		t.Error("a passing preset has to carry its fix, because the verdict prints it when nothing else is broken")
	}
	if got.Facts["preset"] != "nextcloud" {
		t.Errorf("preset fact = %v", got.Facts["preset"])
	}
}

func TestServicePresetWarnsOnAnUnexpectedPort(t *testing.T) {
	got := runServicePreset(context.Background(), presetEnv(t, "media.example.com:9096", "jellyfin"))

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "port 9096", "8096 and 8920", "fails at the very first step")
}

func TestServicePresetWarnsWhenTLSIsExpectedAndPlainHTTPIsBeingTested(t *testing.T) {
	got := runServicePreset(context.Background(), presetEnv(t, "http://vault.example.com", "vaultwarden"))

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "normally published over TLS", "--preset vaultwarden https://vault.example.com")
}

func TestServicePresetSkipsWithoutOne(t *testing.T) {
	got := runServicePreset(context.Background(), testEnv(t, "media.example.com:8096"))

	wantStatus(t, got, StatusSkip)
	wantMentions(t, got, "--preset", "--list-presets")
}

func TestPresetHelpers(t *testing.T) {
	jellyfin, _ := DefaultPresets().Lookup("jellyfin")
	if jellyfin.Port() != 8096 {
		t.Errorf("Port() = %d", jellyfin.Port())
	}
	if !jellyfin.Covers(8920) || jellyfin.Covers(9096) {
		t.Error("Covers is wrong about the preset's own ports")
	}
	if jellyfin.PortsCSV() != "8096, 8920" {
		t.Errorf("PortsCSV() = %q", jellyfin.PortsCSV())
	}
	if jellyfin.PortList() != "8096 and 8920" {
		t.Errorf("PortList() = %q", jellyfin.PortList())
	}

	var none *Preset
	if none.Port() != 0 || none.Covers(80) || none.PortList() != "" || none.PortsCSV() != "" {
		t.Error("a nil preset has to answer harmlessly")
	}
}
