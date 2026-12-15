package agent

import "encoding/json"

const AgentVersion = "1.0.0"

type Policy struct {
	ScanFiles             bool   `json:"scan_files"`
	FileUpload            bool   `json:"file_upload"`
	ClamAV                bool   `json:"clamav"`
	Yara                  bool   `json:"yara"`
	YaraRulesPath         string `json:"yara_rules_path,omitempty"`
	CheckInstalledApps    bool   `json:"check_installed_apps"`
	ReportIntervalMinutes int    `json:"report_interval_minutes"`
	SMSModule             bool   `json:"sms_module"`
	AllowSideload         bool   `json:"allow_sideload"`
	BlockUnknownSources   bool   `json:"block_unknown_sources"`
}

// DefaultPolicy is hash-only and local-scan only. Nothing is uploaded unless the organisation enables it.
func DefaultPolicy() Policy {
	return Policy{ScanFiles: true, FileUpload: false, ClamAV: true, Yara: true, CheckInstalledApps: true, ReportIntervalMinutes: 60, BlockUnknownSources: true}
}

type PolicyResponse struct {
	Policy  Policy `json:"policy"`
	Version int    `json:"version"`
}

type Finding struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
}

type DeviceInfo struct {
	Hostname      string `json:"hostname"`
	OS            string `json:"os"`
	Kernel        string `json:"kernel"`
	PatchLevel    string `json:"patch_level"`
	PatchSource   string `json:"patch_source"`
	RunningAsRoot bool   `json:"running_as_root"`
}

type EngineStatus struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type FileRecord struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
	Scanned bool   `json:"scanned"`
	Verdict string `json:"verdict,omitempty"`
	Engine  string `json:"engine,omitempty"`
	Rule    string `json:"rule,omitempty"`
}

type Report struct {
	ReportID      string         `json:"report_id"`
	AgentVersion  string         `json:"agent_version"`
	OSVersion     string         `json:"os_version"`
	PolicyVersion int            `json:"policy_version"`
	DeviceInfo    DeviceInfo     `json:"device_info"`
	AppsScanned   int            `json:"apps_scanned"`
	FilesScanned  int            `json:"files_scanned"`
	FileHashes    []FileRecord   `json:"file_hashes,omitempty"`
	Engines       []EngineStatus `json:"engines"`
	Findings      []Finding      `json:"findings"`
}

type EnrollResponse struct {
	DeviceID    string          `json:"device_id"`
	OrgID       string          `json:"org_id,omitempty"`
	DeviceToken string          `json:"device_token"`
	Policy      json.RawMessage `json:"policy,omitempty"`
}

type UploadResponse struct {
	ReportID      string `json:"report_id"`
	RiskScore     int    `json:"risk_score"`
	AlertsCreated int    `json:"alerts_created"`
}
