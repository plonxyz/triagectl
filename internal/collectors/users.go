package collectors

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/plonxyz/triagectl/internal/models"
)

type UserAccountsCollector struct{}

func (c *UserAccountsCollector) ID() string          { return "user_accounts" }
func (c *UserAccountsCollector) Name() string        { return "User Accounts" }
func (c *UserAccountsCollector) Description() string { return "Collects local user accounts" }
func (c *UserAccountsCollector) RequiresRoot() bool  { return false }

func (c *UserAccountsCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	var p problems
	users := parseUsers(p.output(ctx, "dscl", ".", "-readall", "/Users",
		"UniqueID", "RealName", "UserShell", "NFSHomeDirectory", "IsHidden"))
	var homes []string
	for _, e := range p.folder("/Users").entries {
		if e.IsDir() {
			homes = append(homes, e.Name())
		}
	}
	return accountArtifacts(c, users, homes), p.err()
}

// accountArtifacts leaves out no account. Service accounts of macOS are
// only marked, because a hidden account can look like one.
func accountArtifacts(c Collector, users []userRecord, homes []string) []models.Artifact {
	var arts []models.Artifact
	known := map[string]bool{}
	for _, u := range users {
		known[u.Home] = true
		_, err := os.Stat(u.Home)
		arts = append(arts, artifact(c, "user_account", "", nil, map[string]interface{}{
			"username": u.Name, "uid": strconv.Itoa(u.UID), "real_name": u.RealName, "shell": u.Shell,
			"home_dir": u.Home, "home_exists": err == nil, "hidden": u.Hidden, "account_exists": true,
			"service_account": u.isService(),
		}))
	}
	// A home directory without an account can belong to a deleted user.
	for _, name := range homes {
		home := filepath.Join("/Users", name)
		if name != ".localized" && name != "Shared" && !known[home] {
			arts = append(arts, artifact(c, "user_account", "", nil, map[string]interface{}{
				"username": name, "home_dir": home, "home_exists": true, "account_exists": false, "service_account": false,
			}))
		}
	}
	return arts
}

type userRecord struct {
	Name, RealName, Shell, Home string
	UID                         int
	Hidden                      bool
}

// isService reports whether this looks like a service account of macOS:
// its usual name, a low number but not that of root, no login, no place
// in /Users, and not hidden.
func (u userRecord) isService() bool {
	shell := filepath.Base(u.Shell)
	return (strings.HasPrefix(u.Name, "_") || u.Name == "daemon" || u.Name == "nobody") &&
		u.UID < 500 && u.UID != 0 && !u.Hidden &&
		(shell == "false" || shell == "nologin") && !strings.HasPrefix(u.Home, "/Users/")
}

// parseUsers reads the output of dscl -readall. Records are separated
// by "-"; a value with spaces follows on the next line.
func parseUsers(out string) []userRecord {
	var users []userRecord
	for _, record := range strings.Split("\n"+out, "\n-\n") {
		values := map[string]string{}
		key := ""
		for _, line := range strings.Split(record, "\n") {
			if strings.HasPrefix(line, " ") && key != "" {
				values[key] = strings.TrimSpace(values[key] + line)
				continue
			}
			k, v, _ := strings.Cut(strings.TrimPrefix(line, "dsAttrTypeNative:"), ":")
			key = k
			values[key] = strings.TrimSpace(v)
		}
		names := strings.Fields(values["RecordName"])
		if len(names) == 0 {
			continue
		}
		uid, _ := strconv.Atoi(values["UniqueID"])
		hidden := strings.ToLower(values["IsHidden"])
		home, _, _ := strings.Cut(values["NFSHomeDirectory"], " /") // can have several values
		users = append(users, userRecord{
			Name: names[0], RealName: values["RealName"], Shell: values["UserShell"], Home: home,
			UID: uid, Hidden: hidden == "1" || hidden == "yes" || hidden == "true",
		})
	}
	return users
}
