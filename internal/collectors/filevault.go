package collectors

import (
	"context"
	"regexp"
	"strings"

	"github.com/plonxyz/triagectl/internal/models"
)

type FileVaultCollector struct{}

func (c *FileVaultCollector) ID() string   { return "filevault" }
func (c *FileVaultCollector) Name() string { return "FileVault Status" }
func (c *FileVaultCollector) Description() string {
	return "Collects FileVault disk encryption status"
}
func (c *FileVaultCollector) RequiresRoot() bool { return false }

func (c *FileVaultCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	var arts []models.Artifact
	var p problems
	if status := strings.TrimSpace(p.output(ctx, "fdesetup", "status")); status != "" {
		arts = append(arts, artifact(c, "filevault_status", "", nil, map[string]interface{}{
			"raw_status": status, "enabled": strings.Contains(status, "FileVault is On"),
		}))
	}
	if out := p.output(ctx, "diskutil", "apfs", "list"); out != "" {
		vols := apfsVolumes(out)
		data := map[string]interface{}{"raw_output": out, "volumes": vols, "volume_count": len(vols)}
		if enc := apfsDataEncrypted(vols); enc != nil {
			data["encrypted"] = enc
		}
		arts = append(arts, artifact(c, "apfs_encryption", "", nil, data))
	}
	return arts, p.err()
}

var (
	apfsRole  = regexp.MustCompile(`APFS Volume Disk \(Role\):\s+(\S+) \((.*)\)`)
	apfsField = regexp.MustCompile(`^[| ]*(Name|FileVault):\s+(.*?)\s*$`)
	apfsCase  = regexp.MustCompile(` \(Case-(in)?sensitive\)$`)
)

func apfsVolumes(out string) []map[string]interface{} {
	var vols []map[string]interface{}
	for _, line := range strings.Split(out, "\n") {
		if m := apfsRole.FindStringSubmatch(line); m != nil {
			vols = append(vols, map[string]interface{}{"device": m[1], "role": m[2]})
		} else if m := apfsField.FindStringSubmatch(line); m != nil && len(vols) > 0 {
			v := vols[len(vols)-1]
			if m[1] == "Name" {
				v["name"] = apfsCase.ReplaceAllString(m[2], "")
			} else {
				v["filevault"], v["encrypted"] = m[2], strings.HasPrefix(m[2], "Yes")
			}
		}
	}
	return vols
}

// apfsDataEncrypted tells whether all volumes with user data are
// encrypted. Other volumes, such as Preboot, never are. It returns nil
// if there is no such volume.
func apfsDataEncrypted(vols []map[string]interface{}) interface{} {
	var result interface{}
	for _, v := range vols {
		if role, _ := v["role"].(string); !strings.Contains(role, "Data") {
			continue
		}
		encrypted := v["encrypted"] == true
		if result == nil || !encrypted {
			result = encrypted
		}
	}
	return result
}
