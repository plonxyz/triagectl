package collectors

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

func TestTCCDecisionIsNamed(t *testing.T) {
	home := fakeHome(t)
	p := filepath.Join(home, "TCC.db")
	ins := "INSERT INTO access VALUES ('kTCCServiceCamera',?,0,?,4,1,NULL,NULL,0,'UNUSED',NULL,0,1700000000)"
	makeDB(t, p, `CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, auth_value INTEGER,
		auth_reason INTEGER, auth_version INTEGER, csreq BLOB, policy_id INTEGER, indirect_object_identifier_type INTEGER,
		indirect_object_identifier TEXT, indirect_object_code_identity BLOB, flags INTEGER, last_modified INTEGER)`,
		[]any{ins, "app.denied", 0}, []any{ins, "app.unknown", 1}, []any{ins, "app.allowed", 2}, []any{ins, "app.limited", 3})

	arts, err := (&TCCCollector{}).collectTCCDatabase(t.Context(), p, "user")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range arts {
		got[a.Data["client"].(string)] = a.Data["decision"].(string)
		if a.EventTime == nil || a.EventTime.Unix() != 1700000000 {
			t.Errorf("event time = %v", a.EventTime)
		}
	}
	want := map[string]string{"app.denied": "denied", "app.unknown": "unknown", "app.allowed": "allowed", "app.limited": "limited"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
}

func TestTCCOldSchema(t *testing.T) {
	home := fakeHome(t)
	p := filepath.Join(home, "TCC.db")
	makeDB(t, p, `CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, allowed INTEGER, prompt_count INTEGER, last_modified INTEGER)`,
		[]any{"INSERT INTO access VALUES ('kTCCServiceCamera','a',0,0,1,1700000000)"})
	arts, err := (&TCCCollector{}).collectTCCDatabase(t.Context(), p, "user")
	if err != nil || len(arts) != 1 || arts[0].Data["decision"] != "denied" {
		t.Errorf("got %v, %v", arts, err)
	}
}

func TestFirewallStates(t *testing.T) {
	for _, c := range []struct {
		global, stealth, block   string
		enabled, hidden, blocked any
	}{
		{"Firewall is enabled. (State = 1)", "Firewall stealth mode is on", "Firewall has block all state set to disabled.", true, true, false},
		{"Firewall is disabled. (State = 0)", "Firewall stealth mode is off", "Firewall has block all state set to disabled.", false, false, false},
		{"Firewall is blocking all non-essential incoming connections. (State = 2)", "Stealth mode enabled", "Firewall has block all state set to enabled.", true, true, true},
		{"Firewall is enabled. (State = 1)", "Stealth mode disabled", "Block all DISABLED!", true, false, false},
		{"something new", "something new", "something new", nil, nil, nil},
	} {
		d := firewallData(c.global, c.stealth, c.block)
		if d["enabled"] != c.enabled || d["stealth_enabled"] != c.hidden || d["block_all_enabled"] != c.blocked {
			t.Errorf("%q / %q / %q: %v", c.global, c.stealth, c.block, d)
		}
	}
}

func TestFirewallAppsAreSplitByRule(t *testing.T) {
	allowed, blocked := firewallApps("Total number of apps = 2 \n1 : /Applications/Good App.app \n             (Allow incoming connections)\n\n2 : /Users/x/bad \n             (Block incoming connections)\n")
	if !reflect.DeepEqual(allowed, []string{"/Applications/Good App.app"}) || !reflect.DeepEqual(blocked, []string{"/Users/x/bad"}) {
		t.Errorf("allowed %q, blocked %q", allowed, blocked)
	}
}

const apfsList = `APFS Containers (2 found)
|
+-- Container disk3 UUID
|   |
|   +-> Volume disk3s1 UUID
|   |   APFS Volume Disk (Role):   disk3s1 (System)
|   |   Name:                      Macintosh HD (Case-insensitive)
|   |   FileVault:                 Yes (Unlocked)
|   |
|   +-> Volume disk3s5 UUID
|       APFS Volume Disk (Role):   disk3s5 (Data)
|       Name:                      Data (Case-insensitive)
|       FileVault:                 No
`

func TestAPFSLooksAtTheDataVolume(t *testing.T) {
	vols := apfsVolumes(apfsList)
	if len(vols) != 2 || vols[1]["role"] != "Data" || vols[1]["name"] != "Data" || vols[0]["encrypted"] != true {
		t.Fatalf("got %v", vols)
	}
	if apfsDataEncrypted(vols) != false {
		t.Error("the unencrypted data volume is reported as encrypted")
	}
}

func TestSystemExtensions(t *testing.T) {
	out := "2 extension(s)\n" +
		"--- com.apple.system_extension.network_extension (Go to 'System Settings')\n" +
		"enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n" +
		"\t\tTEAMID1234\tcom.a.ext (2.20.4/2641)\tA Extension\t[terminated waiting to uninstall on reboot]\n" +
		"*\t*\tTEAMID1234\tcom.a.ext (2.20.6/2655)\tA Extension\t[activated enabled]\n" +
		"\t*\tTEAMID5678\tcom.b.ext (1.0/1)\tB\t[activated waiting for user]\n"
	got, bad := systemExtensions(out)
	if len(got) != 3 || bad != 0 {
		t.Fatalf("got %d entries: %v", len(got), got)
	}
	if got[0]["identifier"] != "com.a.ext" || got[0]["version"] != "2.20.4/2641" || got[0]["team_id"] != "TEAMID1234" || got[0]["enabled"] != false {
		t.Errorf("first: %v", got[0])
	}
	if got[1]["enabled"] != true || got[2]["enabled"] != false || got[2]["state"] != "activated waiting for user" {
		t.Errorf("states: %v / %v", got[1], got[2])
	}
}

func TestKernelExtensionsIgnoreMessages(t *testing.T) {
	out := "Executing: /usr/bin/kmutil showloaded --list-only\nNo variant specified, falling back to release\n" +
		"Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>\n" +
		"    3  219 0                  0          0          com.apple.kpi.bsd (27.3.0) 4CC67340-749E-31AA-9AC2-F44BF63E17B4 <>\n"
	got, bad := kernelExtensions(out)
	if len(got) != 1 || bad != 0 || got[0]["name"] != "com.apple.kpi.bsd" || got[0]["version"] != "27.3.0" {
		t.Errorf("got %v", got)
	}
}

const lsofOutput = "p760\ncrapportd\nLplon\nf11\nau\ntIPv4\nd0x1\nPTCP\nn192.168.1.74:64108->192.168.1.73:49350\nTST=ESTABLISHED\nTQR=0\nTQS=0\n" +
	"f13\nau\ntIPv6\nd0x2\nPTCP\nn[fe80:1::1]:64108->[fe80:1::2]:22\nTST=CLOSE_WAIT\n" +
	"p900\ncGoogle\\x20Chrome\\x20Helper\nLroot\nf5\nau\ntIPv4\nd0x3\nPUDP\nn*:*\n" +
	"f6\nar\ntIPv4\nd0x4\nPTCP\nn127.0.0.1:631\nTST=LISTEN\nf7\nau\ntIPv4\nd0x5\nPICMP\nn*:*\n"

func TestConnectionsFromLsof(t *testing.T) {
	got := parseLsof(lsofOutput)
	chrome := connection{PID: 900, Command: "Google Chrome Helper", User: "root", Family: "IPv4"}
	udp, tcp, icmp := chrome, chrome, chrome
	udp.FD, udp.Access, udp.Device, udp.Proto, udp.Name, udp.LocalAddr = "5", "u", "0x3", "UDP", "*:*", "*"
	tcp.FD, tcp.Access, tcp.Device, tcp.Proto, tcp.Name, tcp.LocalAddr, tcp.LocalPort, tcp.State = "6", "r", "0x4", "TCP", "127.0.0.1:631", "127.0.0.1", 631, "LISTEN"
	icmp.FD, icmp.Access, icmp.Device, icmp.Proto, icmp.Name, icmp.LocalAddr = "7", "u", "0x5", "ICMP", "*:*", "*"
	want := []connection{
		{PID: 760, Command: "rapportd", User: "plon", FD: "11", Access: "u", Device: "0x1", Family: "IPv4", Proto: "TCP", Name: "192.168.1.74:64108->192.168.1.73:49350",
			LocalAddr: "192.168.1.74", LocalPort: 64108, RemoteAddr: "192.168.1.73", RemotePort: 49350, State: "ESTABLISHED"},
		{PID: 760, Command: "rapportd", User: "plon", FD: "13", Access: "u", Device: "0x2", Family: "IPv6", Proto: "TCP", Name: "[fe80:1::1]:64108->[fe80:1::2]:22",
			LocalAddr: "fe80:1::1", LocalPort: 64108, RemoteAddr: "fe80:1::2", RemotePort: 22, State: "CLOSE_WAIT"},
		udp, tcp, icmp,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if d := connectionData(icmp); d["protocol"] != "ICMP" || d["type"] != nil {
		t.Errorf("ICMP is labelled as TCP: %v", d)
	}
}

func TestProcessesFromPS(t *testing.T) {
	names := "    1     0     0 Mon Dec 28 06:26:44 2026       1.3  0.1  32064 launchd\n" +
		"  745     1 99999 Mon Dec  7 06:27:26 2026       0.0  0.0  13024 My App\n" +
		"  800   745 99999 Mon Dec  7 06:27:26 2026       0.0  0.0      0 (gone)\n"
	args := "    1 /sbin/launchd\n  745 /Applications/My App.app/Contents/MacOS/My App --flag  x\n"
	got, bad := parsePS(names, args)
	if len(got) != 3 || bad != 0 || got[0].User != "root" {
		t.Fatalf("got %d processes, %d lines not understood", len(got), bad)
	}
	p := got[1]
	if p.PID != 745 || p.PPID != 1 || p.User != "99999" || p.Name != "My App" ||
		p.Args != "/Applications/My App.app/Contents/MacOS/My App --flag  x" || p.RSS != 13024*1024 {
		t.Errorf("got %+v", p)
	}
	if want := time.Date(2026, 12, 7, 6, 27, 26, 0, time.UTC); !p.Start.Equal(want) {
		t.Errorf("start = %v, want %v", p.Start, want)
	}
}

func TestRunningProcessesIsFastAndComplete(t *testing.T) {
	start := time.Now()
	r := collect(t, &RunningProcessesCollector{})
	if r.err != nil {
		t.Fatal(r.err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
	self, launchd := false, false
	for _, a := range r.arts {
		switch a.Data["pid"] {
		case int32(os.Getpid()):
			self = a.EventTime != nil && time.Since(*a.EventTime) < 10*time.Minute && time.Since(*a.EventTime) > -time.Minute
		case int32(1):
			launchd = a.Data["name"] == "launchd" && a.Data["cmdline"] != ""
		}
	}
	if !self || !launchd {
		t.Errorf("own process with its start time: %v, launchd with name and command line: %v", self, launchd)
	}
}

func TestRoutesNameTheInterface(t *testing.T) {
	got := parseRoutes("Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n" +
		"default            192.168.1.254      UGScg                 en0       \n" +
		"192.168.1.7        a:b:c:d:e:f        UHLWI                 en0   1186\n" +
		"\nInternet6:\nDestination                             Gateway                                 Flags               Netif Expire\n" +
		"::1                                     ::1                                     UHL                   lo0       \n")
	if len(got) != 3 || got[1]["interface"] != "en0" || got[1]["expire"] != "1186" || got[2]["interface"] != "lo0" {
		t.Errorf("got %v", got)
	}
}

func TestUsersFromDirectoryService(t *testing.T) {
	out := "NFSHomeDirectory: /var/db/accessoryupdater\nRealName:\n Accessory Update Daemon\nRecordName: _accessoryupdater\nUniqueID: 278\nUserShell: /usr/bin/false\n-\n" +
		"dsAttrTypeNative:IsHidden: 1\nNFSHomeDirectory: /var/hidden\nRealName:\n Support Account\nRecordName: support\nUniqueID: 401\nUserShell: /bin/zsh\n-\n" +
		"NFSHomeDirectory: /Users/anna\nRealName: Anna\nRecordName: anna com.apple.idms.appleid.prd.1\nUniqueID: 501\nUserShell: /bin/zsh\n"
	got := parseUsers(out)
	if len(got) != 3 || got[0].RealName != "Accessory Update Daemon" || !got[0].isService() {
		t.Fatalf("got %+v", got)
	}
	if u := got[1]; u.Name != "support" || !u.Hidden || u.UID != 401 || u.Home != "/var/hidden" || u.isService() {
		t.Errorf("hidden account: %+v", u)
	}
	if got[2].Name != "anna" {
		t.Errorf("name = %q", got[2].Name)
	}
}

func TestFirstOfSeveralHomeDirectories(t *testing.T) {
	got := parseUsers("NFSHomeDirectory: /var/root /private/var/root\nRecordName: root BUILTIN\\Local System\nUniqueID: 0\nUserShell: /bin/sh\n-\n" +
		"NFSHomeDirectory:\n /Users/with space\nRecordName: x\nUniqueID: 502\nUserShell: /bin/zsh\n")
	if len(got) != 2 || got[0].Home != "/var/root" || got[1].Home != "/Users/with space" {
		t.Errorf("got %+v", got)
	}
}

func TestARPEntries(t *testing.T) {
	got := parseARP("? (192.168.1.1) at (incomplete) on en0 ifscope [ethernet]\nrouter.lan (192.168.1.2) at a:b:c:d:e:f on en0 ifscope [ethernet]\n")
	if len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	if _, ok := got[0]["hostname"]; ok || got[0]["ip"] != "192.168.1.1" {
		t.Errorf("unknown host: %v", got[0])
	}
	if got[1]["hostname"] != "router.lan" || got[1]["mac"] != "a:b:c:d:e:f" || got[1]["interface"] != "en0" {
		t.Errorf("named host: %v", got[1])
	}
}

func TestSecretsInTheEnvironmentAreNotCopied(t *testing.T) {
	arts := environmentArtifacts(&EnvironmentCollector{}, []string{
		"GITHUB_TOKEN=ghp_abcdefghijklmnop", "DB=postgres://app:hunter2@db.example/x", "NOTES=sk-ant-REDACTED-abcdefghijklmnop",
		"PATH=/usr/bin", "DYLD_INSERT_LIBRARIES=/tmp/evil.dylib"})
	all := ""
	for _, a := range arts {
		all += a.Data["key"].(string) + "=" + a.Data["value"].(string) + "\n"
	}
	for _, secret := range []string{"ghp_abc", "hunter2", "sk-ant-REDACTED-abcdefghijklmnop"} {
		if strings.Contains(all, secret) {
			t.Errorf("%s is in the output:\n%s", secret, all)
		}
	}
	for _, keep := range []string{"PATH=/usr/bin", "DYLD_INSERT_LIBRARIES=/tmp/evil.dylib", "db.example", "GITHUB_TOKEN="} {
		if !strings.Contains(all, keep) {
			t.Errorf("%s is missing:\n%s", keep, all)
		}
	}
}

func TestUnifiedLogKeepsTheNewestAndCountsTheRest(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < 10; i++ {
		sb.WriteString(`{"timestamp":"2026-12-31 08:00:0` + string(rune('0'+i)) + `.123456-0600","eventMessage":"m","processImagePath":"/usr/libexec/x","processID":5}` + "\n")
	}
	sb.WriteString(`{"count":10,"finished":1}` + "\n")
	got, seen, err := readLog(strings.NewReader(sb.String()), 3)
	if err != nil || seen != 10 || len(got) != 3 {
		t.Fatalf("kept %d of %d, %v", len(got), seen, err)
	}
	if want := time.Date(2026, 12, 31, 14, 0, 9, 123456000, time.UTC); !got[2].time().Equal(want) {
		t.Errorf("newest = %v, want %v", got[2].time(), want)
	}
	if _, _, err := readLog(strings.NewReader(`{"timestamp":"2026`), 3); err == nil {
		t.Error("cut-off output must be an error")
	}
}

func TestFileSystemEvent(t *testing.T) {
	now := time.Date(2026, 12, 31, 0, 0, 5, 0, time.UTC)
	d, et, ok := parseFSUsage("23:59:59.123456  open              F=5        (R_____)  /private/etc/hosts      0.000012   cat.1234", now)
	if !ok || d["operation"] != "open" || d["process"] != "cat.1234" {
		t.Fatalf("got %v", d)
	}
	if want := time.Date(2026, 12, 30, 23, 59, 59, 123456000, time.UTC); !et.Equal(want) {
		t.Errorf("time = %v, want %v", et, want)
	}
}

func TestNoticesAreNotFailures(t *testing.T) {
	n := models.Notice("needs root")
	if !models.IsNotice(n) || models.IsNotice(nil) || models.IsNotice(os.ErrPermission) {
		t.Error("a plain notice is not recognised")
	}
	var p problems
	p.add(n)
	if !models.IsNotice(p.err()) {
		t.Error("only notices, but reported as a failure")
	}
	p.add(os.ErrPermission)
	if models.IsNotice(p.err()) {
		t.Error("a failure is hidden behind a notice")
	}
}

func TestSIPStates(t *testing.T) {
	for text, want := range map[string]string{
		"System Integrity Protection status: enabled.\n":  "enabled",
		"System Integrity Protection status: disabled.\n": "disabled",
		"System Integrity Protection status: unknown (Custom Configuration).\n\nConfiguration:\n\tApple Internal: disabled\n\tKext Signing: disabled\n\tDebugging Restrictions: enabled\n": "custom",
		"System Integrity Protection status: enabled (Custom Configuration).\n\nConfiguration:\n\tKext Signing: disabled\n":                                                                "custom",
		"no idea": "unknown",
	} {
		if got := sipState(text); got != want {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
}
