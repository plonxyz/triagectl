package collectors

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/plonxyz/triagectl/internal/models"
)

type EnvironmentCollector struct{}

func (c *EnvironmentCollector) ID() string   { return "environment" }
func (c *EnvironmentCollector) Name() string { return "Environment Variables" }
func (c *EnvironmentCollector) Description() string {
	return "Collects environment variables and flags suspicious ones"
}
func (c *EnvironmentCollector) RequiresRoot() bool { return false }

// suspiciousVars are environment variables commonly abused for persistence or injection
var suspiciousVars = map[string]string{
	"DYLD_INSERT_LIBRARIES":      "Dynamic library injection",
	"DYLD_LIBRARY_PATH":          "Library path override",
	"DYLD_FRAMEWORK_PATH":        "Framework path override",
	"DYLD_FALLBACK_LIBRARY_PATH": "Fallback library path override",
	"LD_PRELOAD":                 "Library preload (Linux-style, unusual on macOS)",
	"BASH_ENV":                   "Bash startup script override",
	"ENV":                        "Shell startup script override",
	"PROMPT_COMMAND":             "Command executed before each prompt",
	"http_proxy":                 "HTTP proxy setting",
	"https_proxy":                "HTTPS proxy setting",
	"ALL_PROXY":                  "Global proxy setting",
}

func (c *EnvironmentCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	env := startEnvironment
	if env == nil {
		env = os.Environ()
	}
	return environmentArtifacts(c, env), nil
}

var startEnvironment []string

// SealEnvironment remembers the environment as evidence. Then it limits
// PATH for libraries that look up system tools by themselves.
func SealEnvironment(path string) {
	startEnvironment = os.Environ()
	os.Setenv("PATH", path)
}

func environmentArtifacts(c Collector, env []string) []models.Artifact {
	var arts []models.Artifact
	for _, entry := range env {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		shown := hideSecrets(key, value)
		data := map[string]interface{}{"key": key, "value": shown}
		if shown != value {
			data["redacted"] = true
		}
		typ, reason := "env_variable", suspiciousVars[key]
		if reason == "" && strings.HasPrefix(key, "DYLD_") {
			reason = "DYLD environment variable override"
		}
		if reason != "" {
			typ = "env_variable_suspicious"
			data["suspicious"], data["suspicious_reason"] = true, reason
		}
		arts = append(arts, artifact(c, typ, "", nil, data))
	}
	return arts
}

var (
	secretName = regexp.MustCompile(`(?i)token|secret|passw|passphrase|credential|cookie|private_?key|api_?key|access_?key|auth_?key|pgpass$|_pwd$|(^|_)(key|pass|pat|auth)$|_auth_`)
	// Known forms of tokens, never in the middle of a word: a path such
	// as /opt/disk-tools is evidence.
	secretValue = regexp.MustCompile(`(^|[^A-Za-z0-9])(gh[opusr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[abeprs]-[A-Za-z0-9-]{10,}|[spr]k[-_][A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{12,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_.-]+|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*)`)
	urlPassword = regexp.MustCompile(`(://[^/\s:@]*:)[^/\s]+@`)
)

// hideSecrets removes passwords and tokens as far as it can recognise
// them. The output is passed on to other people, and a secret of the
// person who runs triagectl is no evidence.
func hideSecrets(key, value string) string {
	if value != "" && key != "SSH_AUTH_SOCK" && secretName.MatchString(key) {
		return fmt.Sprintf("[redacted, %d characters]", len(value))
	}
	value = urlPassword.ReplaceAllString(value, "${1}[redacted]@")
	if suspiciousVars[key] != "" || strings.HasPrefix(key, "DYLD_") || key == "PATH" {
		return value // the path is why the variable is collected
	}
	return secretValue.ReplaceAllString(value, "${1}[redacted]")
}
