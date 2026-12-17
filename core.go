package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

type M = map[string]any

// ---------- sing-box config ----------

func tlsBlock(s *State, alpn ...string) M {
	t := M{
		"enabled":          true,
		"certificate_path": filepath.Join(certDir, "cert.pem"),
		"key_path":         filepath.Join(certDir, "key.pem"),
	}
	if s.Cert.Identifier != "" {
		t["server_name"] = s.Cert.Identifier
	}
	if len(alpn) > 0 {
		t["alpn"] = alpn
	}
	return t
}

func realityBlock(in *Inbound) M {
	return M{
		"enabled":     true,
		"server_name": in.RealitySNI,
		"reality": M{
			"enabled":     true,
			"handshake":   M{"server": in.RealitySNI, "server_port": 443},
			"private_key": in.RealityPriv,
			"short_id":    []string{in.ShortID},
		},
	}
}

func transportBlock(in *Inbound) M {
	switch in.Transport {
	case "ws":
		return M{"type": "ws", "path": in.Path}
	case "httpupgrade":
		return M{"type": "httpupgrade", "path": in.Path}
	case "grpc":
		return M{"type": "grpc", "service_name": in.Path}
	}
	return nil
}

func buildInbound(s *State, in *Inbound) M {
	pw := s.Password
	b := M{"type": in.Protocol, "tag": in.Protocol + "-" + in.ID, "listen": "::", "listen_port": in.Port}
	sec := func(alpn ...string) {
		switch in.Security {
		case "tls":
			b["tls"] = tlsBlock(s, alpn...)
		case "reality":
			b["tls"] = realityBlock(in)
		}
	}
	tr := func() {
		if t := transportBlock(in); t != nil {
			b["transport"] = t
		}
	}
	switch in.Protocol {
	case "vless":
		u := M{"name": "user", "uuid": pw}
		if in.Flow != "" {
			u["flow"] = in.Flow
		}
		b["users"] = []M{u}
		tr()
		sec()
	case "vmess":
		b["users"] = []M{{"name": "user", "uuid": pw, "alterId": 0}}
		tr()
		sec()
	case "trojan":
		b["users"] = []M{{"name": "user", "password": pw}}
		tr()
		sec()
	case "anytls":
		b["users"] = []M{{"name": "user", "password": pw}}
		sec()
	case "shadowsocks":
		b["method"] = in.Cipher
		b["password"] = ssPassword(s, in)
	case "hysteria2":
		b["users"] = []M{{"name": "user", "password": pw}}
		if in.Obfs {
			b["obfs"] = M{"type": "salamander", "password": in.ObfsPassword}
		}
		b["tls"] = tlsBlock(s, "h3")
	case "tuic":
		b["users"] = []M{{"name": "user", "uuid": pw, "password": pw}}
		b["congestion_control"] = in.CC
		b["tls"] = tlsBlock(s, "h3")
	case "socks", "http":
		b["users"] = []M{{"username": "user", "password": pw}}
	}
	return b
}

func ssPassword(s *State, in *Inbound) string {
	if strings.HasPrefix(in.Cipher, "2022-") {
		return in.ServerKey
	}
	return s.Password
}

func buildConfig(s *State) ([]byte, int) {
	ins := []M{}
	for _, in := range s.Inbounds {
		if in.Enabled {
			ins = append(ins, buildInbound(s, in))
		}
	}
	cfg := M{
		"log":       M{"level": "warn", "timestamp": true},
		"inbounds":  ins,
		"outbounds": []M{{"type": "direct", "tag": "direct"}},
		// nodes are for reaching the internet, not the VPS's own LAN / localhost
		"route": M{"rules": []M{{"ip_is_private": true, "action": "reject"}}, "final": "direct"},
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return b, len(ins)
}

func genReality() (priv, pub string) {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	return base64.RawURLEncoding.EncodeToString(k.Bytes()), base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes())
}

func genSSKey(cipher string) string {
	n := 32
	if cipher == "2022-blake3-aes-128-gcm" {
		n = 16
	}
	b := make([]byte, n)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// ---------- supervisor ----------

type Core struct {
	mu      sync.Mutex
	cmd     *exec.Cmd
	gen     int
	started time.Time
	lastErr string
	logMu   sync.Mutex
	logs    []string
}

var core = &Core{}

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func (c *Core) log(line string) {
	line = ansiRe.ReplaceAllString(line, "")
	c.logMu.Lock()
	c.logs = append(c.logs, line)
	if len(c.logs) > 300 {
		c.logs = c.logs[len(c.logs)-300:]
	}
	c.logMu.Unlock()
}

func (c *Core) Logs() []string {
	c.logMu.Lock()
	defer c.logMu.Unlock()
	return append([]string{}, c.logs...)
}

func (c *Core) Running() (bool, time.Time, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cmd != nil, c.started, c.lastErr
}

// checkConfig runs `sing-box check` on the given config bytes.
func checkConfig(b []byte) error {
	tmp := coreConf + ".check"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	defer os.Remove(tmp)
	out, err := exec.Command(coreBin, "check", "-c", tmp).CombinedOutput()
	if err != nil {
		return fmt.Errorf("配置检查失败: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// Apply builds the config from st (caller holds stMu), validates it and restarts sing-box.
func (c *Core) Apply(s *State) error {
	b, n := buildConfig(s)
	if _, err := os.Stat(coreBin); err != nil {
		return errors.New("sing-box 内核不存在，请先更新内核")
	}
	if n > 0 {
		if err := checkConfig(b); err != nil {
			return err
		}
	}
	if err := writeFileSync(coreConf, b, 0600); err != nil {
		return err
	}
	c.Restart(n > 0)
	if n > 0 {
		// a port held by another program only shows up when sing-box binds it
		time.Sleep(1500 * time.Millisecond)
		if running, _, _ := c.Running(); !running {
			return fmt.Errorf("sing-box 启动失败: %s", c.lastCoreLine())
		}
	}
	return nil
}

func (c *Core) lastCoreLine() string {
	logs := c.Logs()
	for i := len(logs) - 1; i >= 0; i-- {
		if !strings.HasPrefix(logs[i], "[sbnode]") {
			return logs[i]
		}
	}
	return "未知原因，请看日志"
}

func (c *Core) stopLocked() {
	if c.cmd == nil || c.cmd.Process == nil {
		return
	}
	p := c.cmd.Process
	p.Signal(syscall.SIGTERM)
	c.mu.Unlock()
	for i := 0; i < 80; i++ {
		time.Sleep(100 * time.Millisecond)
		c.mu.Lock()
		running := c.cmd != nil
		c.mu.Unlock()
		if !running {
			break
		}
		if i == 50 {
			p.Kill()
		}
	}
	c.mu.Lock()
}

func (c *Core) Restart(run bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	c.stopLocked()
	c.lastErr = ""
	if run {
		c.startLocked(c.gen)
	}
}

func (c *Core) Stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	c.stopLocked()
}

func (c *Core) startLocked(gen int) {
	cmd := exec.Command(coreBin, "run", "-c", coreConf)
	cmd.Dir = baseDir
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	go func() {
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			c.log(sc.Text())
		}
		io.Copy(io.Discard, pr) // keep draining so sing-box never blocks on a full pipe
	}()
	if err := cmd.Start(); err != nil {
		c.lastErr = err.Error()
		c.log("[sbnode] 启动失败: " + err.Error() + "，5 秒后重试")
		pw.Close()
		go c.retry(gen)
		return
	}
	c.cmd, c.started = cmd, time.Now()
	c.log(fmt.Sprintf("[sbnode] sing-box 已启动 pid=%d", cmd.Process.Pid))
	go func() {
		err := cmd.Wait()
		pw.Close()
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.cmd == cmd {
			c.cmd = nil
		}
		if c.gen != gen {
			return // intentional stop / restart
		}
		msg := "sing-box 退出"
		if err != nil {
			msg += ": " + err.Error()
		}
		c.lastErr = msg
		c.log("[sbnode] " + msg + "，5 秒后重启")
		go c.retry(gen)
	}()
}

func (c *Core) retry(gen int) {
	time.Sleep(5 * time.Second)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen == gen && c.cmd == nil {
		c.startLocked(gen)
	}
}

func coreVersion() string {
	out, err := exec.Command(coreBin, "version").Output()
	if err != nil {
		return ""
	}
	line := strings.SplitN(string(out), "\n", 2)[0]
	return strings.TrimPrefix(line, "sing-box version ")
}

// ---------- download ----------

func ghURL(proxy, u string) string {
	if proxy == "" {
		return u
	}
	return strings.TrimRight(proxy, "/") + "/" + u
}

func latestTag(proxy string) (string, error) {
	cl := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Get("https://github.com/SagerNet/sing-box/releases/latest")
	if err == nil {
		resp.Body.Close()
		if loc := resp.Header.Get("Location"); strings.Contains(loc, "/tag/v") {
			return loc[strings.LastIndex(loc, "/tag/v")+6:], nil
		}
	}
	// fallback: API (also through proxy)
	resp, err = (&http.Client{Timeout: 20 * time.Second}).Get(ghURL(proxy, "https://api.github.com/repos/SagerNet/sing-box/releases/latest"))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var r struct {
		Tag string `json:"tag_name"`
	}
	json.NewDecoder(resp.Body).Decode(&r)
	if r.Tag == "" {
		return "", fmt.Errorf("无法获取 sing-box 最新版本 (HTTP %d)", resp.StatusCode)
	}
	return strings.TrimPrefix(r.Tag, "v"), nil
}

func coreArch() (string, bool) {
	switch runtime.GOARCH {
	case "amd64", "arm64", "386", "loong64":
		return runtime.GOARCH, true
	case "arm":
		return "armv7", true
	case "s390x", "riscv64", "ppc64le":
		return runtime.GOARCH, false
	case "mipsle":
		return "mipsle-softfloat", false
	}
	return runtime.GOARCH, false
}

// updateCore downloads the newest sing-box (static musl build when available).
func updateCore(proxy string, logf func(string)) (string, error) {
	ver, err := latestTag(proxy)
	if err != nil {
		return "", err
	}
	if cur := coreVersion(); cur == ver {
		logf("内核已是最新版本 " + ver)
		return ver, nil
	}
	arch, musl := coreArch()
	name := fmt.Sprintf("sing-box-%s-linux-%s", ver, arch)
	if musl {
		name += "-musl"
	}
	u := ghURL(proxy, fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/v%s/%s.tar.gz", ver, name))
	logf("下载 " + u)
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Get(u)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("下载失败 HTTP %d", resp.StatusCode)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return "", err
	}
	tr := tar.NewReader(gz)
	os.MkdirAll(filepath.Dir(coreBin), 0755)
	tmp := coreBin + ".new"
	found := false
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		if filepath.Base(h.Name) != "sing-box" || h.Typeflag != tar.TypeReg {
			continue
		}
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0755)
		if err != nil {
			return "", err
		}
		_, err = io.Copy(f, io.LimitReader(tr, 256<<20))
		f.Close()
		if err != nil {
			return "", err
		}
		found = true
		break
	}
	if !found {
		return "", errors.New("压缩包里没有 sing-box")
	}
	if out, err := exec.Command(tmp, "version").CombinedOutput(); err != nil {
		os.Remove(tmp)
		return "", fmt.Errorf("新内核无法运行: %v %s", err, out)
	}
	if err := os.Rename(tmp, coreBin); err != nil {
		return "", err
	}
	logf("内核已更新到 " + ver)
	return ver, nil
}
