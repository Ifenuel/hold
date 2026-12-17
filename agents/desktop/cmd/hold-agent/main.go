package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"online.eagleeye/holdagent/internal/agent"
)

func main() {
	var (
		configPath   = flag.String("config", agent.DefaultConfigPath(), "config file path")
		serverURL    = flag.String("server", "", "Hold Platform HTTPS base URL")
		enrollFlag   = flag.Bool("enroll", false, "enroll this device with --enroll-token")
		enrollToken  = flag.String("enroll-token", os.Getenv("HOLD_ENROLLMENT_TOKEN"), "one-time enrollment token (or HOLD_ENROLLMENT_TOKEN)")
		deviceName   = flag.String("device-name", "", "device display name (default: hostname)")
		once         = flag.Bool("once", false, "fetch policy, scan once, upload report, exit")
		loop         = flag.Bool("loop", false, "run continuously using the policy interval")
		scanDirs     = flag.String("scan-dirs", "", "comma-separated folders to hash/scan (default: ~/Downloads,~/Desktop,~/Documents)")
		yaraRules    = flag.String("yara-rules", "", "local YARA rules file (overrides policy yara_rules_path)")
		verifyMan    = flag.String("verify-update", "", "verify this update manifest file")
		verifySig    = flag.String("signature", "", "detached Ed25519 signature file for --verify-update")
		updatePubKey = flag.String("update-pubkey", "", "base64 Ed25519 public key for update verification")
		showVersion  = flag.Bool("version", false, "print agent version")
		uiMode       = flag.Bool("ui", false, "open the Hold terminal dashboard")
	)
	flag.Parse()
	if *showVersion {
		fmt.Println("hold-agent", agent.AgentVersion)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *verifyMan != "" {
		if err := verifyUpdateFiles(*verifyMan, *verifySig, *updatePubKey); err != nil {
			fmt.Fprintln(os.Stderr, "update verification failed:", err)
			os.Exit(1)
		}
		return
	}

	cfg, err := agent.LoadConfig(*configPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(os.Stderr, "cannot load config:", err)
		os.Exit(1)
	}
	if *serverURL != "" {
		cfg.ServerURL = *serverURL
	}
	if cfg.ServerURL == "" {
		cfg.ServerURL = os.Getenv("HOLD_SERVER_URL")
	}

	if *enrollFlag {
		if err := enrollDevice(ctx, &cfg, *configPath, *enrollToken, *deviceName); err != nil {
			fmt.Fprintln(os.Stderr, "enroll failed:", err)
			os.Exit(1)
		}
		return
	}

	dirs := agent.DefaultScanDirs()
	if strings.TrimSpace(*scanDirs) != "" {
		dirs = nil
		for _, d := range strings.Split(*scanDirs, ",") {
			if d = strings.TrimSpace(d); d != "" {
				dirs = append(dirs, d)
			}
		}
	}
	if *uiMode || (flag.NArg() == 0 && !*once && !*loop && !*enrollFlag && *verifyMan == "" && !*showVersion) {
		if isTerminal(os.Stdin) && isTerminal(os.Stdout) {
			runUI(ctx, &cfg, *configPath, dirs, *yaraRules)
			return
		}
		printHelp(isTerminal(os.Stdout))
		return
	}
	if *once || *loop {
		if cfg.DeviceToken == "" {
			fmt.Fprintln(os.Stderr, agent.ErrNotEnrolled)
			os.Exit(1)
		}
		if *once {
			if _, err := runOnce(ctx, cfg, *configPath, dirs, *yaraRules); err != nil {
				fmt.Fprintln(os.Stderr, "run failed:", err)
			}
			return
		}
		runLoop(ctx, cfg, *configPath, dirs, *yaraRules)
		return
	}
	flag.Usage()
}

func verifyUpdateFiles(manifestPath, sigPath, pubKey string) error {
	if manifestPath == "" || sigPath == "" || pubKey == "" {
		return errors.New("--verify-update needs --signature and --update-pubkey")
	}
	manifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(sigPath)
	if err != nil {
		return err
	}
	m, err := agent.VerifyUpdate(manifest, string(sig), pubKey)
	if err != nil {
		return err
	}
	fmt.Printf("update verified: version %s sha256 %s url %s\n", m.Version, m.SHA256, m.URL)
	return nil
}

func newDeviceID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func enrollDevice(ctx context.Context, cfg *agent.Config, configPath, token, name string) error {
	if cfg.ServerURL == "" {
		return errors.New("--server is required")
	}
	if strings.TrimSpace(token) == "" {
		return errors.New("--enroll-token or HOLD_ENROLLMENT_TOKEN is required")
	}
	client, err := agent.NewAPIClient(cfg.ServerURL)
	if err != nil {
		return err
	}
	if cfg.DeviceID == "" {
		cfg.DeviceID, err = newDeviceID()
		if err != nil {
			return err
		}
	}
	info := agent.CollectDeviceInfo()
	if name == "" {
		name = info.Hostname
	}
	resp, err := client.Enroll(ctx, agent.EnrollRequest{
		Token: token, DeviceID: cfg.DeviceID, Name: name, Platform: runtimeOS(),
		OSVersion: info.OS + "; kernel " + info.Kernel, AgentVersion: agent.AgentVersion,
	})
	if err != nil {
		return err
	}
	if resp.DeviceToken == "" {
		return errors.New("server returned no device token")
	}
	cfg.DeviceToken = resp.DeviceToken
	if err := agent.SaveConfig(configPath, *cfg); err != nil {
		return err
	}
	fmt.Printf("enrolled device %s (%s); config saved to %s with 0600 permissions\n", cfg.DeviceID, name, configPath)
	return nil
}

func runOnce(ctx context.Context, cfg agent.Config, configPath string, dirs []string, yaraRules string) (time.Duration, error) {
	client, err := agent.NewAPIClient(cfg.ServerURL)
	if err != nil {
		return 0, err
	}
	presp, err := client.FetchPolicy(ctx, cfg.DeviceToken)
	if err != nil {
		return 0, err
	}
	policy := presp.Policy
	interval := time.Duration(policy.ReportIntervalMinutes) * time.Minute
	if yaraRules != "" {
		policy.YaraRulesPath = yaraRules
	}
	info := agent.CollectDeviceInfo()
	report := agent.Report{ReportID: newReportID(), AgentVersion: agent.AgentVersion,
		OSVersion: info.OS + "; kernel " + info.Kernel, PolicyVersion: presp.Version,
		DeviceInfo: info, Findings: []agent.Finding{}}
	report.Findings = append(report.Findings, agent.DesktopFindings(info, configPath)...)
	if policy.CheckInstalledApps {
		packages, source := agent.PackageInventory(ctx)
		report.AppsScanned = len(packages)
		if source == "unavailable" {
			report.Findings = append(report.Findings, agent.Finding{Severity: "low", Code: "DESKTOP_INVENTORY_UNAVAILABLE", Title: "Package inventory unavailable", Detail: "No supported package inventory (dpkg, rpm, Windows registry or macOS Applications) was found."})
		}
	}
	if policy.ScanFiles && len(dirs) > 0 {
		out := agent.ScanFiles(ctx, dirs, policy)
		report.FilesScanned = len(out.Files)
		report.FileHashes = out.Files
		report.Engines = out.Engines
		report.Findings = append(report.Findings, out.Findings...)
	} else {
		report.Engines = []agent.EngineStatus{{Name: "file_scan", Status: "skipped", Detail: "file scan is disabled by policy or no scan directories exist"}}
	}
	resp, err := client.UploadReport(ctx, cfg.DeviceToken, report)
	if err != nil {
		return interval, err
	}
	fmt.Printf("report %s uploaded: risk score %d, alerts created %d, files hashed %d, findings %d\n",
		resp.ReportID, resp.RiskScore, resp.AlertsCreated, report.FilesScanned, len(report.Findings))
	for _, e := range report.Engines {
		fmt.Printf("engine %s: %s %s\n", e.Name, e.Status, e.Detail)
	}
	return interval, nil
}

func runtimeOS() string { return runtime.GOOS }

func newReportID() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("rep-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
