package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"online.eagleeye/holdagent/internal/agent"
)

const (
	uiReset = "\033[0m"
	uiBlue  = "\033[38;5;33m"
	uiCyan  = "\033[38;5;75m"
	uiGreen = "\033[38;5;42m"
	uiAmber = "\033[38;5;214m"
	uiRed   = "\033[38;5;203m"
	uiMuted = "\033[38;5;245m"
	uiBold  = "\033[1m"
	uiClear = "\033[2J\033[H"
)

func uiColor(on bool, code string) string {
	if !on {
		return ""
	}
	return code
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func printBanner(color bool) {
	b := uiColor(color, uiBlue)
	c := uiColor(color, uiCyan)
	m := uiColor(color, uiMuted)
	r := uiColor(color, uiReset)
	bold := uiColor(color, uiBold)
	platform := "Linux desktop protection"
	if runtime.GOOS == "windows" {
		platform = "Windows desktop protection"
	} else if runtime.GOOS == "darwin" {
		platform = "macOS desktop protection"
	}
	fmt.Printf("%s%s  HOLD%s %sAGENT%s  %s%s%s\n", b, bold, r, c, r, m, platform, r)
	fmt.Printf("%s  Checks files, packages and device posture. Files stay on this machine.%s\n\n", m, r)
}

func printHelp(color bool) {
	printBanner(color)
	fmt.Println("  Usage: hold-agent [flags]")
	fmt.Println("")
	fmt.Println("  --ui                         Open the Hold terminal dashboard")
	fmt.Println("  --server URL                 Hold Platform HTTPS base URL")
	fmt.Println("  --config PATH                Config file path")
	fmt.Println("  --enroll --enroll-token T    Enroll this device")
	fmt.Println("  --once                       Scan once and upload a report")
	fmt.Println("  --loop                       Scan continuously using the policy interval")
	fmt.Println("  --scan-dirs A,B              Folders to hash and scan")
	fmt.Println("  --yara-rules FILE            Local YARA rules file")
	fmt.Println("  --version                    Print agent version")
	fmt.Println("")
	fmt.Println("  Run with no flags to open the dashboard.")
}

func runUI(ctx context.Context, cfg *agent.Config, configPath string, dirs []string, yaraRules string) {
	color := isTerminal(os.Stdout)
	reader := bufio.NewReader(os.Stdin)
	for {
		if color {
			fmt.Print(uiClear)
		}
		printBanner(color)
		status := uiColor(color, uiGreen) + "Enrolled" + uiColor(color, uiReset)
		if cfg.DeviceToken == "" {
			status = uiColor(color, uiAmber) + "Not enrolled" + uiColor(color, uiReset)
		}
		server := cfg.ServerURL
		if server == "" {
			server = "not set"
		}
		device := cfg.DeviceID
		if device == "" {
			device = "not created yet"
		}
		fmt.Printf("  Status   %s\n", status)
		fmt.Printf("  Server   %s\n", server)
		fmt.Printf("  Device   %s\n", device)
		fmt.Printf("  Config   %s\n\n", configPath)
		fmt.Println("  1  Scan now")
		fmt.Println("  2  Enroll this device")
		fmt.Println("  3  Device details")
		fmt.Println("  4  Show all commands")
		fmt.Println("  0  Exit")
		fmt.Print("\n  Choose: ")
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		choice := strings.TrimSpace(line)
		fmt.Println()
		switch choice {
		case "1":
			if cfg.DeviceToken == "" {
				fmt.Println("  This device is not enrolled yet. Choose 2 to enroll first.")
			} else {
				fmt.Println("  Scanning and sending the report...")
				if _, err := runOnce(ctx, *cfg, configPath, dirs, yaraRules); err != nil {
					fmt.Println("  Scan failed:", err)
				}
			}
		case "2":
			server := prompt(reader, "  Server URL", cfg.ServerURL)
			token := prompt(reader, "  Enrollment token", "")
			name := prompt(reader, "  Device name", "")
			if server == "" || token == "" {
				fmt.Println("  Server URL and enrollment token are required.")
			} else {
				cfg.ServerURL = server
				if err := enrollDevice(ctx, cfg, configPath, token, name); err != nil {
					fmt.Println("  Enroll failed:", err)
				}
			}
		case "3":
			info := agent.CollectDeviceInfo()
			fmt.Printf("  Hostname   %s\n", info.Hostname)
			fmt.Printf("  OS         %s\n", info.OS)
			fmt.Printf("  Kernel     %s\n", info.Kernel)
			fmt.Printf("  Patch      %s (%s)\n", info.PatchLevel, info.PatchSource)
			fmt.Printf("  Root       %v\n", info.RunningAsRoot)
			fmt.Printf("  Agent      %s\n", agent.AgentVersion)
		case "4":
			printHelp(color)
		case "0", "q", "quit", "exit":
			return
		default:
			fmt.Println("  Choose 0, 1, 2, 3 or 4.")
		}
		fmt.Print("\n  Press Enter to continue...")
		_, _ = reader.ReadString('\n')
	}
}

func prompt(reader *bufio.Reader, label, current string) string {
	if current != "" {
		fmt.Printf("%s [%s]: ", label, current)
	} else {
		fmt.Printf("%s: ", label)
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		return current
	}
	value := strings.TrimSpace(line)
	if value == "" {
		return current
	}
	return value
}

func runLoop(ctx context.Context, cfg agent.Config, configPath string, dirs []string, yaraRules string) {
	for {
		interval, err := runOnce(ctx, cfg, configPath, dirs, yaraRules)
		if err != nil {
			fmt.Fprintln(os.Stderr, "run failed:", err)
		}
		if interval <= 0 {
			interval = time.Duration(agent.DefaultPolicy().ReportIntervalMinutes) * time.Minute
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}
