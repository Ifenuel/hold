package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type APIClient struct {
	BaseURL string
	HTTP    *http.Client
}

func NewAPIClient(baseURL string) (*APIClient, error) {
	b := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if b == "" {
		return nil, errors.New("server URL is required")
	}
	u, err := url.Parse(b)
	if err != nil || u.Host == "" {
		return nil, errors.New("server URL is not valid")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost")) {
		return nil, errors.New("server URL must use https (http is allowed only for localhost testing)")
	}
	tr := &http.Transport{TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 20 * time.Second}
	return &APIClient{BaseURL: b, HTTP: &http.Client{Timeout: 30 * time.Second, Transport: tr}}, nil
}

func (c *APIClient) do(ctx context.Context, method, path string, body any, bearer string, out any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var detail struct {
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(raw, &detail)
		msg := detail.Detail
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
		}
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return fmt.Errorf("server returned %d: %s", resp.StatusCode, msg)
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

type EnrollRequest struct {
	Token        string `json:"token"`
	DeviceID     string `json:"device_id"`
	Name         string `json:"name"`
	Platform     string `json:"platform"`
	OSVersion    string `json:"os_version"`
	AgentVersion string `json:"agent_version"`
}

func (c *APIClient) Enroll(ctx context.Context, req EnrollRequest) (EnrollResponse, error) {
	var out EnrollResponse
	err := c.do(ctx, http.MethodPost, "/api/v1/devices/enroll", req, "", &out)
	return out, err
}

func (c *APIClient) FetchPolicy(ctx context.Context, deviceToken string) (PolicyResponse, error) {
	var wire struct {
		Policy  *Policy `json:"policy"`
		Version int     `json:"version"`
	}
	err := c.do(ctx, http.MethodGet, "/api/v1/devices/me/policy", nil, deviceToken, &wire)
	out := PolicyResponse{Policy: DefaultPolicy(), Version: wire.Version}
	if wire.Policy != nil {
		out.Policy = *wire.Policy
	}
	return out, err
}

func (c *APIClient) UploadReport(ctx context.Context, deviceToken string, report Report) (UploadResponse, error) {
	var out UploadResponse
	err := c.do(ctx, http.MethodPost, "/api/v1/devices/me/reports", report, deviceToken, &out)
	return out, err
}
