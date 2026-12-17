package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

var (
	baseDir   = envOr("SBNODE_DIR", "/etc/sbnode")
	statePath = filepath.Join(baseDir, "state.json")
	certDir   = filepath.Join(baseDir, "cert")
	coreBin   = filepath.Join(baseDir, "bin", "sing-box")
	coreConf  = filepath.Join(baseDir, "config.json")
)

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

type PanelConf struct {
	Port       int    `json:"port"`
	Path       string `json:"path"` // "/xxxx"
	User       string `json:"user"`
	PassHash   string `json:"pass_hash"`
	SessionKey string `json:"session_key"`
}

type CertConf struct {
	Mode       string    `json:"mode"`      // acme | self
	Challenge  string    `json:"challenge"` // http | tls | cf
	CFToken    string    `json:"cf_token,omitempty"`
	Email      string    `json:"email,omitempty"`
	Identifier string    `json:"identifier"` // domain or IP the cert is for
	Issued     bool      `json:"issued"`     // a real CA cert is on disk
	NotAfter   time.Time `json:"not_after"`
	LastError  string    `json:"last_error,omitempty"`
	LastTry    time.Time `json:"last_try"`
}

type Inbound struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Protocol  string `json:"protocol"` // vless vmess trojan shadowsocks hysteria2 tuic anytls socks http
	Port      int    `json:"port"`
	Enabled   bool   `json:"enabled"`
	Transport string `json:"transport,omitempty"` // tcp ws grpc httpupgrade
	Path      string `json:"path,omitempty"`      // ws/httpupgrade path or grpc service name
	Security  string `json:"security,omitempty"`  // none tls reality
	Flow      string `json:"flow,omitempty"`

	RealitySNI  string `json:"reality_sni,omitempty"`
	RealityPriv string `json:"reality_priv,omitempty"`
	RealityPub  string `json:"reality_pub,omitempty"`
	ShortID     string `json:"short_id,omitempty"`

	Cipher    string `json:"cipher,omitempty"`
	ServerKey string `json:"server_key,omitempty"`

	Obfs         bool   `json:"obfs,omitempty"`
	ObfsPassword string `json:"obfs_password,omitempty"`
	CC           string `json:"cc,omitempty"`
}

type State struct {
	Panel    PanelConf  `json:"panel"`
	Password string     `json:"password"`  // node password (UUID) shared by every inbound
	Host     string     `json:"host"`      // address written into share links
	HostAuto bool       `json:"host_auto"` // host is the detected public IP; follow it if it changes
	Domain   string     `json:"domain,omitempty"`
	Cert     CertConf   `json:"cert"`
	SubToken string     `json:"sub_token"`
	GHProxy  string     `json:"gh_proxy,omitempty"`
	Inbounds []*Inbound `json:"inbounds"`
}

var (
	stMu sync.Mutex
	st   *State
)

func readState(p string) (*State, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	s := &State{}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("parse %s: %w", p, err)
	}
	if s.Panel.Port == 0 || s.Password == "" || s.Panel.User == "" || s.Panel.PassHash == "" || len(s.Panel.SessionKey) < 32 {
		return nil, fmt.Errorf("%s 内容不完整", p)
	}
	return s, nil
}

// loadState falls back to the backup copy if the main file was damaged
// (for example by a power cut in the middle of a write).
func loadState() (*State, error) {
	s, err := readState(statePath)
	if err == nil {
		return s, nil
	}
	if os.IsNotExist(err) {
		if _, e := os.Stat(statePath + ".bak"); e != nil {
			return nil, err
		}
	}
	if b, e2 := readState(statePath + ".bak"); e2 == nil {
		fmt.Fprintln(os.Stderr, "state.json 损坏，已从备份恢复:", err)
		saveState(b)
		return b, nil
	}
	return nil, err
}

func saveState(s *State) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileSync(statePath+".bak", b, 0600); err != nil {
		return err
	}
	return writeFileSync(statePath, b, 0600)
}

// writeFileSync writes atomically and durably: temp file, fsync, rename, fsync dir.
func writeFileSync(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func randAlnum(n int) string {
	const cs = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, n)
	rand.Read(b)
	for i := range b {
		b[i] = cs[int(b[i])%len(cs)]
	}
	return string(b)
}

func newUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
