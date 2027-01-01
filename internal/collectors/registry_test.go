package collectors

import "testing"

// The package pulls in code that runs at program start. On M5 Macs
// go-m1cpu v0.1.7 dereferenced a NULL pointer there and every command,
// even --version, crashed.
func TestRegistryHasUniqueIDs(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range Registry {
		if seen[c.ID()] {
			t.Errorf("collector ID %q is registered twice", c.ID())
		}
		seen[c.ID()] = true
	}
	if len(seen) == 0 {
		t.Fatal("no collectors registered")
	}
}

// Users select collectors by ID and query the database with it.
func TestIDsStayTheSame(t *testing.T) {
	want := []string{
		"arp_cache", "browser_history", "environment", "extensions", "filevault",
		"firewall", "fsevents", "gatekeeper", "installed_apps", "knowledgec",
		"launch_agents", "login_items", "network_connections", "network_interfaces", "open_files",
		"running_processes", "quarantine_events", "recent_files", "scheduled_tasks", "shell_history",
		"ssh_config", "system_info", "system_logs", "tcc_permissions", "unified_logs",
		"user_accounts",
	}
	if len(Registry) != len(want) {
		t.Errorf("%d collectors, want %d", len(Registry), len(want))
	}
	have := map[string]bool{}
	for _, c := range Registry {
		have[c.ID()] = true
	}
	for _, id := range want {
		if !have[id] {
			t.Errorf("collector %s is gone", id)
		}
	}
}
