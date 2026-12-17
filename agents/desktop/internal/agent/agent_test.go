package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestHashFileAndCollectFiles(t *testing.T) {
	dir := t.TempDir()
	content := []byte("hold agent hash test\n")
	p := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(p, filepath.Join(dir, "link.txt")); err != nil {
			t.Fatal(err)
		}
	}
	files := CollectFiles([]string{dir})
	if len(files) != 1 || files[0] != p {
		t.Fatalf("expected only regular file, got %v", files)
	}
	sum, size, err := HashFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if size != int64(len(content)) {
		t.Fatalf("size = %d", size)
	}
	want := sha256.Sum256(content)
	if sum != hex.EncodeToString(want[:]) {
		t.Fatalf("hash mismatch: %s", sum)
	}
}

func TestHashOnlyDoesNotScanOrUpload(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := Policy{ScanFiles: true, FileUpload: false, ClamAV: false, Yara: false}
	out := ScanFiles(context.Background(), []string{dir}, p)
	if len(out.Files) != 1 || out.Files[0].Scanned {
		t.Fatalf("hash-only must not mark scanned: %+v", out.Files)
	}
	if len(out.Findings) != 0 {
		t.Fatalf("unexpected findings: %+v", out.Findings)
	}
	if len(out.Engines) != 2 || out.Engines[0].Status != "disabled" || out.Engines[1].Status != "disabled" {
		t.Fatalf("engines = %+v", out.Engines)
	}
}

func TestMissingEnginesAreReportedNotFaked(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir) // empty PATH except nothing executable in dir
	p := Policy{ScanFiles: true, ClamAV: true, Yara: true, YaraRulesPath: filepath.Join(dir, "rules.yar")}
	out := ScanFiles(context.Background(), []string{dir}, p)
	if len(out.Findings) != 0 {
		t.Fatalf("must not invent findings: %+v", out.Findings)
	}
	if out.Engines[0].Status != "not_installed" {
		t.Fatalf("clamav = %+v", out.Engines[0])
	}
	if out.Engines[1].Status == "ran" {
		t.Fatalf("yara must not run without binary: %+v", out.Engines[1])
	}
}

func TestLocalEngineMockScripts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script test is Linux-only")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "invoice.pdf")
	if err := os.WriteFile(target, []byte("not a real pdf"), 0o600); err != nil {
		t.Fatal(err)
	}
	rules := filepath.Join(dir, "rules.yar")
	if err := os.WriteFile(rules, []byte("rule Suspicious_Script { condition: true }"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	// Mock scripts stand in for locally installed ClamAV and YARA; no real malware is used.
	clam := "#!/bin/sh\nfor last; do :; done\necho \"$last: Eicar-Test-Signature FOUND\"\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "clamscan"), []byte(clam), 0o700); err != nil {
		t.Fatal(err)
	}
	yara := "#!/bin/sh\nfor last; do :; done\necho \"Suspicious_Script $last\"\n"
	if err := os.WriteFile(filepath.Join(bin, "yara"), []byte(yara), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	p := Policy{ScanFiles: true, ClamAV: true, Yara: true, YaraRulesPath: rules}
	out := ScanFiles(context.Background(), []string{dir}, p)
	if len(out.Findings) != 2 {
		t.Fatalf("expected ClamAV and YARA findings, got %+v", out.Findings)
	}
	if out.Findings[0].Code != "FILE_CLAMAV" || out.Findings[1].Code != "FILE_YARA" {
		t.Fatalf("findings = %+v", out.Findings)
	}
	if out.Files[0].SHA256 == "" {
		t.Fatal("missing hash")
	}
}

func TestPolicyDefaultsAndDesktopFindings(t *testing.T) {
	p := DefaultPolicy()
	if p.FileUpload {
		t.Fatal("file upload must default off")
	}
	fs := DesktopFindings(DeviceInfo{RunningAsRoot: true}, "")
	if len(fs) != 1 || fs[0].Code != "DESKTOP_RUNNING_AS_ROOT" {
		t.Fatalf("findings = %+v", fs)
	}
	osName := ParseOSRelease("NAME=Ubuntu\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n")
	if osName != "Ubuntu 24.04 LTS" {
		t.Fatalf("os = %q", osName)
	}
}

func TestConfigPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := SaveConfig(path, Config{ServerURL: "https://hold.example.com", DeviceID: "dev1", DeviceToken: "hx_dev_secret"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("perm = %o", info.Mode().Perm())
	}
	c, err := LoadConfig(path)
	if err != nil || c.DeviceToken != "hx_dev_secret" {
		t.Fatalf("load = %+v, %v", c, err)
	}
	warn, err := ConfigPermWarning(path)
	if err != nil || warn {
		t.Fatalf("warn = %v, %v", warn, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		warn, _ = ConfigPermWarning(path)
		if !warn {
			t.Fatal("expected permission warning")
		}
	}
}

func TestAPIClientAgainstLocalServer(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/devices/enroll":
			var req EnrollRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Token != "hx_enroll_test" || req.Platform == "" {
				t.Errorf("bad enroll request: %+v", req)
			}
			_ = json.NewEncoder(w).Encode(EnrollResponse{DeviceID: req.DeviceID, DeviceToken: "hx_dev_test"})
		case "/api/v1/devices/me/policy":
			gotAuth = r.Header.Get("Authorization")
			if gotAuth != "Bearer hx_dev_test" {
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"detail":"bad token"}`))
				return
			}
			_, _ = w.Write([]byte(`{"version":3,"policy":{"scan_files":true,"file_upload":false,"clamav":false,"yara":false,"check_installed_apps":true,"report_interval_minutes":30}}`))
		case "/api/v1/devices/me/reports":
			if r.Header.Get("Authorization") != "Bearer hx_dev_test" {
				w.WriteHeader(401)
				return
			}
			_, _ = w.Write([]byte(`{"report_id":"r1","risk_score":42,"alerts_created":1}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	client, err := NewAPIClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	enr, err := client.Enroll(ctx, EnrollRequest{Token: "hx_enroll_test", DeviceID: "dev1", Name: "test", Platform: "linux", OSVersion: "test", AgentVersion: AgentVersion})
	if err != nil || enr.DeviceToken != "hx_dev_test" {
		t.Fatalf("enroll = %+v, %v", enr, err)
	}
	pol, err := client.FetchPolicy(ctx, enr.DeviceToken)
	if err != nil {
		t.Fatal(err)
	}
	if pol.Version != 3 || pol.Policy.ClamAV || pol.Policy.ReportIntervalMinutes != 30 {
		t.Fatalf("policy = %+v", pol)
	}
	up, err := client.UploadReport(ctx, enr.DeviceToken, Report{ReportID: "r1", Findings: []Finding{}, Engines: []EngineStatus{}})
	if err != nil || up.RiskScore != 42 || up.AlertsCreated != 1 {
		t.Fatalf("upload = %+v, %v", up, err)
	}
	if gotAuth == "" {
		t.Fatal("policy did not send Authorization")
	}
	if _, err := NewAPIClient("http://example.com"); err == nil {
		t.Fatal("plain http remote URL must be rejected")
	}
}

func TestSignedUpdateVerification(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"version":"1.0.1","url":"https://downloads.example.com/hold-agent-1.0.1.tar.gz","sha256":"` + strings.Repeat("ab", 32) + `","published_at":"2026-12-15T12:00:00Z"}`)
	sig := SignUpdateManifest(manifest, priv)
	m, err := VerifyUpdate(manifest, sig, base64.StdEncoding.EncodeToString(pub))
	if err != nil || m.Version != "1.0.1" {
		t.Fatalf("verify = %+v, %v", m, err)
	}
	tampered := []byte(strings.Replace(string(manifest), "1.0.1", "1.0.2", 1))
	if _, err := VerifyUpdate(tampered, sig, base64.StdEncoding.EncodeToString(pub)); err == nil {
		t.Fatal("tampered manifest must fail")
	}
	bad := []byte(`{"version":"1.0.1","url":"http://downloads.example.com/a.tar.gz","sha256":"` + strings.Repeat("ab", 32) + `"}`)
	if _, err := VerifyUpdate(bad, SignUpdateManifest(bad, priv), base64.StdEncoding.EncodeToString(pub)); err == nil {
		t.Fatal("http URL must fail")
	}
}
