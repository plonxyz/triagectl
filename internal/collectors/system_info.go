package collectors

import (
	"context"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/host"

	"github.com/plonxyz/triagectl/internal/models"
)

type SystemInfoCollector struct{}

func (c *SystemInfoCollector) ID() string          { return "system_info" }
func (c *SystemInfoCollector) Name() string        { return "System Information" }
func (c *SystemInfoCollector) Description() string { return "Collects basic system information" }
func (c *SystemInfoCollector) RequiresRoot() bool  { return false }

var serialNumber = regexp.MustCompile(`"IOPlatformSerialNumber" = "([^"]+)"`)

func (c *SystemInfoCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	var p problems
	info, err := host.InfoWithContext(ctx)
	if info == nil {
		return nil, err
	}
	p.add(err)
	data := map[string]interface{}{
		"hostname": hostname(), "os": info.OS, "platform": info.Platform,
		"platform_family": info.PlatformFamily, "platform_version": info.PlatformVersion,
		"macos_version":  strings.TrimSpace(p.output(ctx, "sw_vers", "-productVersion")),
		"build_version":  strings.TrimSpace(p.output(ctx, "sw_vers", "-buildVersion")),
		"kernel_version": info.KernelVersion, "kernel_arch": info.KernelArch,
		"uptime_seconds": info.Uptime, "boot_time": utc(time.Unix(int64(info.BootTime), 0)),
		"procs": info.Procs, "architecture": runtime.GOARCH, "num_cpus": runtime.NumCPU(),
		"serial_number": "", "utc_offset": time.Now().Format("-07:00"),
	}
	if m := serialNumber.FindStringSubmatch(p.output(ctx, "ioreg", "-rd1", "-c", "IOPlatformExpertDevice")); m != nil {
		data["serial_number"] = m[1]
	}
	return []models.Artifact{artifact(c, "system_info", "", nil, data)}, p.err()
}
