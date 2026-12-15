package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	maxFiles        = 200
	maxFileBytes    = 100 * 1024 * 1024
	defaultScanDirs = "~/Downloads,~/Desktop,~/Documents"
)

func DefaultScanDirs() []string {
	var out []string
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	for _, name := range []string{"Downloads", "Desktop", "Documents"} {
		p := filepath.Join(home, name)
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			out = append(out, p)
		}
	}
	return out
}

func HashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return "", 0, err
	}
	if n > maxFileBytes {
		return "", 0, fmt.Errorf("file is larger than 100 MB: %s", path)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func CollectFiles(roots []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, root := range roots {
		if root == "" {
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if len(out) >= maxFiles {
				return filepath.SkipAll
			}
			if d.IsDir() {
				name := d.Name()
				if path != root && (name == ".cache" || name == "node_modules" || name == ".git" || name == ".local") {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			info, err := d.Info()
			if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxFileBytes {
				return nil
			}
			abs, err := filepath.Abs(path)
			if err != nil {
				abs = path
			}
			if !seen[abs] {
				seen[abs] = true
				out = append(out, abs)
			}
			return nil
		})
	}
	return out
}

type ScanOutcome struct {
	Files    []FileRecord
	Engines  []EngineStatus
	Findings []Finding
	Archived bool // reserved: upload only if organisation turns it on
}

var clamLine = regexp.MustCompile(`^(.*):\s+(.+)\s+FOUND$`)

// ScanFiles hashes files and optionally runs locally installed ClamAV and YARA.
// File bytes are read only by the local engines and are never uploaded by this function.
func ScanFiles(ctx context.Context, roots []string, p Policy) ScanOutcome {
	files := CollectFiles(roots)
	out := ScanOutcome{Files: make([]FileRecord, 0, len(files))}
	index := map[string]int{}
	for _, f := range files {
		sum, size, err := HashFile(f)
		if err != nil {
			continue
		}
		index[f] = len(out.Files)
		out.Files = append(out.Files, FileRecord{Path: f, Size: size, SHA256: sum})
	}

	if p.ClamAV {
		if len(out.Files) == 0 {
			out.Engines = append(out.Engines, EngineStatus{Name: "clamav", Status: "no_files", Detail: "no eligible files in scan directories"})
		} else if path, err := exec.LookPath("clamscan"); err != nil {
			out.Engines = append(out.Engines, EngineStatus{Name: "clamav", Status: "not_installed", Detail: "install ClamAV to enable local virus scanning"})
		} else {
			args := append([]string{"--no-summary", "--infected"}, files...)
			cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
			cmd := exec.CommandContext(cctx, path, args...)
			output, runErr := cmd.CombinedOutput()
			cancel()
			text := string(output)
			infected := map[string]string{}
			for _, line := range strings.Split(text, "\n") {
				line = strings.TrimSpace(line)
				m := clamLine.FindStringSubmatch(line)
				if len(m) == 3 {
					infected[m[1]] = strings.TrimSpace(m[2])
				}
			}
			code := 0
			if ee, ok := runErr.(*exec.ExitError); ok {
				code = ee.ExitCode()
			}
			if runErr != nil && code != 1 {
				out.Engines = append(out.Engines, EngineStatus{Name: "clamav", Status: "error", Detail: strings.TrimSpace(text)})
			} else {
				detail := fmt.Sprintf("%d files checked", len(out.Files))
				if len(infected) > 0 {
					detail = fmt.Sprintf("%d infected of %d files", len(infected), len(out.Files))
				}
				out.Engines = append(out.Engines, EngineStatus{Name: "clamav", Status: "ran", Detail: detail})
				for i := range out.Files {
					out.Files[i].Scanned = true
					if sig, ok := infected[out.Files[i].Path]; ok {
						out.Files[i].Verdict = "malicious"
						out.Files[i].Engine = "clamav"
						out.Files[i].Rule = sig
						out.Findings = append(out.Findings, Finding{Severity: "critical", Code: "FILE_CLAMAV", Title: "ClamAV found malware", Detail: fmt.Sprintf("%s matched signature %q (SHA-256 %s)", out.Files[i].Path, sig, out.Files[i].SHA256)})
					} else {
						out.Files[i].Verdict = "clean"
						out.Files[i].Engine = "clamav"
					}
				}
			}
		}
	} else {
		out.Engines = append(out.Engines, EngineStatus{Name: "clamav", Status: "disabled"})
	}

	if p.Yara {
		switch {
		case len(out.Files) == 0:
			out.Engines = append(out.Engines, EngineStatus{Name: "yara", Status: "no_files", Detail: "no eligible files in scan directories"})
		case strings.TrimSpace(p.YaraRulesPath) == "":
			out.Engines = append(out.Engines, EngineStatus{Name: "yara", Status: "no_rules", Detail: "set yara_rules_path in policy or --yara-rules"})
		default:
			if _, err := os.Stat(p.YaraRulesPath); err != nil {
				out.Engines = append(out.Engines, EngineStatus{Name: "yara", Status: "no_rules", Detail: "rules file not found"})
			} else if path, err := exec.LookPath("yara"); err != nil {
				out.Engines = append(out.Engines, EngineStatus{Name: "yara", Status: "not_installed", Detail: "install YARA to enable local rule scanning"})
			} else {
				args := append([]string{"-r", p.YaraRulesPath}, files...)
				cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
				cmd := exec.CommandContext(cctx, path, args...)
				output, runErr := cmd.CombinedOutput()
				cancel()
				text := string(output)
				if runErr != nil && strings.TrimSpace(text) == "" {
					out.Engines = append(out.Engines, EngineStatus{Name: "yara", Status: "error", Detail: runErr.Error()})
				} else {
					matches := 0
					for _, line := range strings.Split(text, "\n") {
						fields := strings.Fields(strings.TrimSpace(line))
						if len(fields) < 2 {
							continue
						}
						rule, target := fields[0], strings.Join(fields[1:], " ")
						if i, ok := index[target]; ok {
							matches++
							out.Files[i].Scanned = true
							out.Files[i].Verdict = "matched"
							out.Files[i].Engine = "yara"
							out.Files[i].Rule = rule
							out.Findings = append(out.Findings, Finding{Severity: "high", Code: "FILE_YARA", Title: "YARA rule matched", Detail: fmt.Sprintf("%s matched rule %q (SHA-256 %s)", target, rule, out.Files[i].SHA256)})
						}
					}
					detail := fmt.Sprintf("%d files checked; %d matches", len(out.Files), matches)
					out.Engines = append(out.Engines, EngineStatus{Name: "yara", Status: "ran", Detail: detail})
				}
			}
		}
	} else {
		out.Engines = append(out.Engines, EngineStatus{Name: "yara", Status: "disabled"})
	}
	if p.FileUpload {
		out.Engines = append(out.Engines, EngineStatus{Name: "file_upload", Status: "not_implemented", Detail: "upload stays off; files remain local in this build"})
	}
	return out
}
