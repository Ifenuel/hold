package agent

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func ParseOSRelease(content string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			v := strings.TrimPrefix(line, "PRETTY_NAME=")
			v = strings.Trim(v, `"'`)
			if v != "" {
				return v
			}
		}
	}
	return "Linux (unknown distribution)"
}

func CollectDeviceInfo() DeviceInfo {
	host, _ := os.Hostname()
	switch runtime.GOOS {
	case "windows":
		version := strings.TrimSpace(runCommand("cmd", "/C", "ver"))
		if i := strings.Index(version, "Version "); i >= 0 {
			v := version[i+len("Version "):]
			if j := strings.IndexByte(v, ']'); j >= 0 {
				v = v[:j]
			}
			version = strings.TrimSpace(v)
		}
		if version == "" {
			version = "unknown"
		}
		return DeviceInfo{
			Hostname: host, OS: "Microsoft Windows", Kernel: version,
			PatchLevel: version, PatchSource: "windows-ver", RunningAsRoot: false,
		}
	case "darwin":
		product := strings.TrimSpace(runCommand("sw_vers", "-productName"))
		if product == "" {
			product = "macOS"
		}
		version := strings.TrimSpace(runCommand("sw_vers", "-productVersion"))
		build := strings.TrimSpace(runCommand("sw_vers", "-buildVersion"))
		kernel := strings.TrimSpace(runCommand("uname", "-r"))
		osName := strings.TrimSpace(product + " " + version)
		patch := strings.TrimSpace(version + " (" + build + ")")
		if kernel == "" {
			kernel = "unknown"
		}
		return DeviceInfo{
			Hostname: host, OS: osName, Kernel: kernel,
			PatchLevel: patch, PatchSource: "sw_vers", RunningAsRoot: os.Geteuid() == 0,
		}
	}
	osName := "Linux (unknown distribution)"
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		osName = ParseOSRelease(string(b))
	}
	kernel := strings.TrimSpace(readSmallFile("/proc/sys/kernel/osrelease"))
	if kernel == "" {
		kernel = "unknown"
	}
	return DeviceInfo{
		Hostname: host, OS: osName, Kernel: kernel,
		// Linux has no single OS security-patch date like Android/Windows. Report real versions, never invent a date.
		PatchLevel:    osName + "; kernel " + kernel,
		PatchSource:   "distro-version-and-kernel-release",
		RunningAsRoot: os.Geteuid() == 0,
	}
}

func runCommand(name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return ""
	}
	return string(out)
}

func readSmallFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

// PackageInventory lists installed packages using the platform's real package manager.
func PackageInventory(ctx context.Context) ([]string, string) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "windows":
		script := `Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object { $_.DisplayName + [char]9 + $_.DisplayVersion }`
		if out, err := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", script).Output(); err == nil {
			lines := parsePackageLines(string(out))
			if len(lines) > 0 {
				return lines, "windows-registry"
			}
		}
		return nil, "unavailable"
	case "darwin":
		var out []string
		seen := map[string]bool{}
		home, _ := os.UserHomeDir()
		dirs := []string{"/Applications", "/System/Applications", "/System/Applications/Utilities"}
		if home != "" {
			dirs = append(dirs, filepath.Join(home, "Applications"))
		}
		for _, dir := range dirs {
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				name := e.Name()
				if strings.HasSuffix(strings.ToLower(name), ".app") && !seen[name] {
					seen[name] = true
					out = append(out, name)
				}
			}
		}
		if len(out) > 0 {
			if len(out) > 5000 {
				out = out[:5000]
			}
			return out, "macos-applications"
		}
		if b, err := exec.CommandContext(ctx, "pkgutil", "--pkgs").Output(); err == nil {
			lines := parsePackageLines(string(b))
			if len(lines) > 0 {
				return lines, "pkgutil"
			}
		}
		return nil, "unavailable"
	}
	if path, err := exec.LookPath("dpkg-query"); err == nil {
		out, err := exec.CommandContext(ctx, path, "-W", "-f=${Package}\t${Version}\n").Output()
		if err == nil {
			return parsePackageLines(string(out)), "dpkg"
		}
	}
	if path, err := exec.LookPath("rpm"); err == nil {
		out, err := exec.CommandContext(ctx, path, "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n").Output()
		if err == nil {
			return parsePackageLines(string(out)), "rpm"
		}
	}
	return nil, "unavailable"
}

func parsePackageLines(text string) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		out = append(out, line)
		if len(out) >= 5000 {
			break
		}
	}
	return out
}

func DesktopFindings(dev DeviceInfo, configPath string) []Finding {
	var out []Finding
	if dev.RunningAsRoot {
		out = append(out, Finding{Severity: "high", Code: "DESKTOP_RUNNING_AS_ROOT", Title: "Agent is running as root", Detail: "Run the agent as the desktop user, not root. Least privilege limits damage if the agent is compromised."})
	}
	if configPath != "" {
		if warn, err := ConfigPermWarning(configPath); err == nil && warn {
			out = append(out, Finding{Severity: "medium", Code: "DESKTOP_CONFIG_PERMS", Title: "Agent config file is not owner-only", Detail: "Set permissions on " + configPath + " to 0600 so other local users cannot read the device token."})
		}
	}
	return out
}
