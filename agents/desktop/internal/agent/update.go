package agent

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

type UpdateManifest struct {
	Version     string `json:"version"`
	URL         string `json:"url"`
	SHA256      string `json:"sha256"`
	PublishedAt string `json:"published_at,omitempty"`
	MinVersion  string `json:"min_version,omitempty"`
	Notes       string `json:"notes,omitempty"`
}

// VerifyUpdate checks a detached Ed25519 signature over the exact manifest bytes.
// The manifest itself pins the download URL and SHA-256 of the installer.
func VerifyUpdate(manifestBytes []byte, signatureB64, publicKeyB64 string) (UpdateManifest, error) {
	var m UpdateManifest
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(publicKeyB64))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return m, errors.New("update public key must be base64-encoded Ed25519 (32 bytes)")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signatureB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return m, errors.New("signature must be base64-encoded Ed25519 (64 bytes)")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), manifestBytes, sig) {
		return m, errors.New("update manifest signature is invalid")
	}
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		return m, fmt.Errorf("update manifest is not valid JSON: %w", err)
	}
	if strings.TrimSpace(m.Version) == "" {
		return m, errors.New("update manifest has no version")
	}
	u, err := url.Parse(m.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return m, errors.New("update URL must be https")
	}
	sum := strings.ToLower(strings.TrimSpace(m.SHA256))
	if len(sum) != 64 {
		return m, errors.New("update sha256 must be 64 hex characters")
	}
	if _, err := hex.DecodeString(sum); err != nil {
		return m, errors.New("update sha256 is not hex")
	}
	if m.PublishedAt != "" {
		if _, err := time.Parse(time.RFC3339, m.PublishedAt); err != nil {
			return m, errors.New("published_at must be RFC3339")
		}
	}
	m.SHA256 = sum
	return m, nil
}

func SignUpdateManifest(manifestBytes []byte, privateKey ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, manifestBytes))
}
