package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"
)

//go:embed index.html
var indexHTML []byte

var version = "dev"

// ---------- auth ----------

func signSession(user string, exp int64, key string) string {
	m := hmac.New(sha256.New, []byte(key))
	fmt.Fprintf(m, "%s|%d", user, exp)
	return fmt.Sprintf("%d.%s", exp, hex.EncodeToString(m.Sum(nil)))
}

func authed(r *http.Request) bool {
	c, err := r.Cookie("sbs")
	if err != nil {
		return false
	}
	parts := strings.SplitN(c.Value, ".", 2)
	exp, _ := strconv.ParseInt(parts[0], 10, 64)
	if exp < time.Now().Unix() {
		return false
	}
	stMu.Lock()
	want := signSession(st.Panel.User, exp, st.Panel.SessionKey)
	stMu.Unlock()
	return hmac.Equal([]byte(c.Value), []byte(want))
}

var (
	failMu sync.Mutex
	fails  = map[string][]time.Time{}
)

func clientIP(r *http.Request) string {
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

// reserveAttempt counts this login attempt up front (so parallel requests
// cannot slip past the limit); a successful login clears the record.
func reserveAttempt(ip string) bool {
	failMu.Lock()
	defer failMu.Unlock()
	if len(fails) > 10000 {
		for k, v := range fails {
			if len(v) == 0 || time.Since(v[len(v)-1]) > 15*time.Minute {
				delete(fails, k)
			}
		}
	}
	var keep []time.Time
	for _, t := range fails[ip] {
		if time.Since(t) < 15*time.Minute {
			keep = append(keep, t)
		}
	}
	if len(keep) >= 5 {
		fails[ip] = keep
		return false
	}
	fails[ip] = append(keep, time.Now())
	return true
}

func clearAttempts(ip string) {
	failMu.Lock()
	delete(fails, ip)
	failMu.Unlock()
}

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	writeJSON(w, 400, M{"error": err.Error()})
}

// network reports which transports an inbound listens on.
func network(proto string) string {
	switch proto {
	case "hysteria2", "tuic":
		return "udp"
	case "shadowsocks":
		return "tcp+udp"
	}
	return "tcp"
}

func netOverlap(a, b string) bool {
	return strings.Contains(a, "tcp") && strings.Contains(b, "tcp") || strings.Contains(a, "udp") && strings.Contains(b, "udp")
}

func openPorts(port int, nw string) {
	for _, p := range strings.Split(nw, "+") {
		openPort(port, p)
	}
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

func cleanName(n string) string {
	n = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 {
			return -1
		}
		return r
	}, strings.TrimSpace(n))
	if rs := []rune(n); len(rs) > 40 {
		n = string(rs[:40])
	}
	return n
}

var pathRe = regexp.MustCompile(`^[A-Za-z0-9_\-./]{1,64}$`)

// normalize fills defaults and validates an inbound in place.
func normalize(s *State, in *Inbound) error {
	in.Name = cleanName(in.Name)
	if in.Port < 1 || in.Port > 65535 {
		return errors.New("端口必须在 1-65535 之间")
	}
	nw := network(in.Protocol)
	if strings.Contains(nw, "tcp") && in.Port == s.Panel.Port {
		return errors.New("端口和面板端口冲突")
	}
	if s.Cert.Mode == "acme" && strings.Contains(nw, "tcp") &&
		(s.Cert.Challenge == "http" && in.Port == 80 || s.Cert.Challenge == "tls" && in.Port == 443) {
		return fmt.Errorf("TCP %d 端口要留给证书自动续期验证，请换一个端口，或在证书页改用其它验证方式", in.Port)
	}
	for _, o := range s.Inbounds {
		if o.ID != in.ID && o.Port == in.Port && netOverlap(network(o.Protocol), nw) {
			return fmt.Errorf("端口 %d 已被 %s 使用", in.Port, linkName(s, o))
		}
	}
	keepTr := func(allowed ...string) error {
		if in.Transport == "" {
			in.Transport = "tcp"
		}
		ok := false
		for _, a := range allowed {
			ok = ok || a == in.Transport
		}
		if !ok {
			return fmt.Errorf("%s 不支持传输方式 %s", in.Protocol, in.Transport)
		}
		in.Path = strings.TrimSpace(in.Path)
		if in.Transport == "grpc" {
			in.Path = strings.Trim(in.Path, "/")
		}
		switch in.Transport {
		case "ws", "httpupgrade":
			if in.Path == "" || in.Path == "/" {
				in.Path = "/" + randAlnum(8)
			}
			if !strings.HasPrefix(in.Path, "/") {
				in.Path = "/" + in.Path
			}
		case "grpc":
			if in.Path == "" {
				in.Path = randAlnum(8)
			}
		default:
			in.Path = ""
		}
		if in.Path != "" && !pathRe.MatchString(in.Path) {
			return errors.New("路径只能包含字母数字和 _-./")
		}
		return nil
	}
	keepSec := func(allowed ...string) error {
		if in.Security == "" {
			in.Security = allowed[0]
		}
		for _, a := range allowed {
			if a == in.Security {
				return nil
			}
		}
		return fmt.Errorf("%s 不支持安全类型 %s", in.Protocol, in.Security)
	}
	clear := func() { in.Transport, in.Path, in.Security, in.Flow = "", "", "", "" }
	switch in.Protocol {
	case "vless", "trojan", "vmess":
		secs := []string{"reality", "tls", "none"}
		if in.Protocol == "vmess" {
			secs = []string{"none", "tls"}
		}
		if in.Protocol == "trojan" {
			secs = []string{"tls", "reality"}
		}
		if err := keepSec(secs...); err != nil {
			return err
		}
		trs := []string{"tcp", "ws", "grpc", "httpupgrade"}
		if in.Security == "reality" {
			trs = []string{"tcp", "grpc"}
		}
		if err := keepTr(trs...); err != nil {
			return err
		}
		if in.Protocol != "vless" || in.Transport != "tcp" || in.Security == "none" {
			in.Flow = ""
		} else if in.Flow != "" {
			in.Flow = "xtls-rprx-vision"
		}
	case "anytls":
		in.Transport, in.Path, in.Flow = "", "", ""
		if err := keepSec("tls", "reality"); err != nil {
			return err
		}
	case "shadowsocks":
		clear()
		switch in.Cipher {
		case "":
			in.Cipher = "2022-blake3-aes-128-gcm"
		case "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
			"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305":
		default:
			return errors.New("不支持的加密方式")
		}
		if strings.HasPrefix(in.Cipher, "2022-") {
			want := 32
			if in.Cipher == "2022-blake3-aes-128-gcm" {
				want = 16
			}
			if raw, err := decodeB64(in.ServerKey); err != nil || len(raw) != want {
				in.ServerKey = genSSKey(in.Cipher)
			}
		} else {
			in.ServerKey = ""
		}
	case "hysteria2":
		clear()
		if in.Obfs && in.ObfsPassword == "" {
			in.ObfsPassword = randAlnum(16)
		}
	case "tuic":
		clear()
		switch in.CC {
		case "bbr", "cubic", "new_reno":
		default:
			in.CC = "bbr"
		}
	case "socks", "http":
		clear()
	default:
		return errors.New("不支持的协议")
	}
	if in.Security == "reality" {
		in.RealitySNI = strings.ToLower(strings.TrimSpace(in.RealitySNI))
		if in.RealitySNI == "" {
			in.RealitySNI = "www.microsoft.com"
		}
		if !hostRe.MatchString(in.RealitySNI) || net.ParseIP(in.RealitySNI) != nil {
			return errors.New("Reality 伪装站必须是域名")
		}
		if in.RealityPriv == "" || in.RealityPub == "" {
			in.RealityPriv, in.RealityPub = genReality()
		}
		if in.ShortID == "" {
			in.ShortID = randHex(4)
		}
	} else {
		in.RealitySNI, in.RealityPriv, in.RealityPub, in.ShortID = "", "", "", ""
	}
	if in.Protocol != "hysteria2" {
		in.Obfs, in.ObfsPassword = false, ""
	}
	if in.Protocol != "shadowsocks" {
		in.Cipher, in.ServerKey = "", ""
	}
	if in.Protocol != "tuic" {
		in.CC = ""
	}
	return nil
}

func openPort(port int, proto string) {
	if out, err := exec.Command("ufw", "status").Output(); err == nil && strings.Contains(string(out), "Status: active") {
		exec.Command("ufw", "allow", fmt.Sprintf("%d/%s", port, proto)).Run()
	}
	if err := exec.Command("firewall-cmd", "--state").Run(); err == nil {
		exec.Command("firewall-cmd", "--permanent", fmt.Sprintf("--add-port=%d/%s", port, proto)).Run()
		exec.Command("firewall-cmd", "--reload").Run()
	}
}

func scheme() string {
	if st.Cert.Issued {
		return "https"
	}
	return "http"
}

func panelURL(s *State) string {
	return fmt.Sprintf("%s://%s%s/", scheme(), hostPort(s.Host, s.Panel.Port), s.Panel.Path)
}

func subURL(s *State) string {
	return fmt.Sprintf("%s://%s/s/%s", scheme(), hostPort(s.Host, s.Panel.Port), s.SubToken)
}

// commit applies st to sing-box and saves it. If sing-box rejects the change
// (bad config, port held by another program) the change is undone and the
// previous config is started again. Caller holds stMu.
func commit(w http.ResponseWriter, revert func()) bool {
	if err := core.Apply(st); err != nil {
		revert()
		core.Apply(st)
		fail(w, err)
		return false
	}
	if err := saveState(st); err != nil {
		fail(w, fmt.Errorf("已生效但保存失败（重启后会丢失）: %w", err))
		return false
	}
	return true
}

// mergeSecrets keeps server-side keys the browser does not hold, and the
// enabled flag, when an existing inbound is edited.
func mergeSecrets(in, old *Inbound) {
	in.Enabled = old.Enabled
	if old.Security == "reality" && in.Security == "reality" {
		in.RealityPriv, in.RealityPub = old.RealityPriv, old.RealityPub
		if in.ShortID == "" {
			in.ShortID = old.ShortID
		}
	}
	if in.Cipher == old.Cipher {
		in.ServerKey = old.ServerKey
	}
	if in.ObfsPassword == "" {
		in.ObfsPassword = old.ObfsPassword
	}
}

// ---------- handlers ----------

func apiState(w http.ResponseWriter) {
	stMu.Lock()
	defer stMu.Unlock()
	running, started, lastErr := core.Running()
	type row struct {
		*Inbound
		Link string `json:"link"`
	}
	rows := []row{}
	for _, in := range st.Inbounds {
		c := *in
		c.RealityPriv = "" // the browser never needs it; the server keeps it on edit
		rows = append(rows, row{&c, shareLink(st, in)})
	}
	up := ""
	if running {
		up = time.Since(started).Truncate(time.Second).String()
	}
	writeJSON(w, 200, M{
		"version":  version,
		"core":     M{"running": running, "uptime": up, "error": lastErr, "version": coreVersion()},
		"host":     st.Host,
		"domain":   st.Domain,
		"password": st.Password,
		"gh_proxy": st.GHProxy,
		"user":     st.Panel.User,
		"cert": M{"mode": st.Cert.Mode, "challenge": st.Cert.Challenge, "identifier": st.Cert.Identifier,
			"issued": st.Cert.Issued, "not_after": st.Cert.NotAfter, "error": st.Cert.LastError, "email": st.Cert.Email,
			"has_cf": st.Cert.CFToken != ""},
		"sub":      subURL(st),
		"inbounds": rows,
	})
}

func handleAPI(w http.ResponseWriter, r *http.Request, sub string) {
	w.Header().Set("Cache-Control", "no-store")
	if sub == "login" && r.Method == "POST" {
		ip := clientIP(r)
		if !reserveAttempt(ip) {
			writeJSON(w, 429, M{"error": "失败次数过多，请 15 分钟后再试"})
			return
		}
		var req struct{ User, Pass string }
		json.NewDecoder(r.Body).Decode(&req)
		stMu.Lock()
		user, key, hash := st.Panel.User, st.Panel.SessionKey, st.Panel.PassHash
		stMu.Unlock()
		// always run bcrypt so a wrong username takes as long as a wrong password
		pwOK := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Pass)) == nil
		if !pwOK || !hmac.Equal([]byte(req.User), []byte(user)) {
			writeJSON(w, 401, M{"error": "用户名或密码错误"})
			return
		}
		clearAttempts(ip)
		exp := time.Now().Add(7 * 24 * time.Hour).Unix()
		http.SetCookie(w, &http.Cookie{Name: "sbs", Value: signSession(user, exp, key), Path: "/",
			HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil, MaxAge: 7 * 86400})
		writeJSON(w, 200, M{"ok": true})
		return
	}
	if !authed(r) {
		writeJSON(w, 401, M{"error": "未登录"})
		return
	}
	// read-only endpoints are GET; everything else must be POST/DELETE and carry
	// the custom header our JS sets (a cross-site form cannot add it)
	readOnly := sub == "state" || sub == "logs" || sub == "export"
	if readOnly != (r.Method == "GET") || (!readOnly && r.Header.Get("X-Req") != "1") {
		writeJSON(w, 405, M{"error": "bad request"})
		return
	}
	switch sub {
	case "logout":
		http.SetCookie(w, &http.Cookie{Name: "sbs", Value: "", Path: "/", MaxAge: -1})
		writeJSON(w, 200, M{"ok": true})
	case "state":
		apiState(w)
	case "logs":
		writeJSON(w, 200, M{"logs": core.Logs()})
	case "inbound":
		switch r.Method {
		case "POST":
			in := &Inbound{}
			if err := json.NewDecoder(r.Body).Decode(in); err != nil {
				fail(w, err)
				return
			}
			stMu.Lock()
			defer stMu.Unlock()
			idx := -1
			for i, o := range st.Inbounds {
				if in.ID != "" && o.ID == in.ID {
					idx = i
				}
			}
			if in.ID != "" && idx < 0 {
				fail(w, errors.New("节点不存在，可能已被删除，请刷新"))
				return
			}
			if idx < 0 {
				in.ID, in.Enabled = randHex(3), true
			} else {
				mergeSecrets(in, st.Inbounds[idx])
			}
			if err := normalize(st, in); err != nil {
				fail(w, err)
				return
			}
			old := append([]*Inbound(nil), st.Inbounds...)
			if idx < 0 {
				st.Inbounds = append(st.Inbounds, in)
			} else {
				st.Inbounds[idx] = in
			}
			if !commit(w, func() { st.Inbounds = old }) {
				return
			}
			go openPorts(in.Port, network(in.Protocol))
			writeJSON(w, 200, M{"ok": true})
		case "DELETE":
			id := r.URL.Query().Get("id")
			stMu.Lock()
			defer stMu.Unlock()
			old := st.Inbounds
			var keep []*Inbound
			for _, o := range st.Inbounds {
				if o.ID != id {
					keep = append(keep, o)
				}
			}
			st.Inbounds = keep
			if !commit(w, func() { st.Inbounds = old }) {
				return
			}
			writeJSON(w, 200, M{"ok": true})
		default:
			writeJSON(w, 405, M{"error": "bad request"})
		}
	case "toggle":
		id := r.URL.Query().Get("id")
		stMu.Lock()
		defer stMu.Unlock()
		for _, o := range st.Inbounds {
			if o.ID == id {
				o.Enabled = !o.Enabled
				if !commit(w, func() { o.Enabled = !o.Enabled }) {
					return
				}
			}
		}
		writeJSON(w, 200, M{"ok": true})
	case "settings":
		var req struct {
			Host, Password, GHProxy string
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			fail(w, err)
			return
		}
		req.Host = strings.ToLower(strings.Trim(strings.TrimSpace(req.Host), "[]"))
		req.Password = strings.TrimSpace(req.Password)
		if net.ParseIP(req.Host) == nil && !hostRe.MatchString(req.Host) {
			fail(w, errors.New("节点地址无效"))
			return
		}
		if !uuidRe.MatchString(req.Password) {
			fail(w, errors.New("节点密码必须是标准 UUID 格式 (8-4-4-4-12)，VLESS/VMess/TUIC 需要"))
			return
		}
		stMu.Lock()
		defer stMu.Unlock()
		oldPw, oldHost, oldAuto, oldGH := st.Password, st.Host, st.HostAuto, st.GHProxy
		oldKeys := map[string]string{}
		for _, in := range st.Inbounds {
			oldKeys[in.ID] = in.ServerKey
		}
		if req.Host != st.Host {
			st.HostAuto = false
		}
		st.Host, st.Password, st.GHProxy = req.Host, strings.ToLower(req.Password), strings.TrimSpace(req.GHProxy)
		if st.Password != oldPw {
			// SS2022 keys are separate from the UUID: rotate them with it
			for _, in := range st.Inbounds {
				if strings.HasPrefix(in.Cipher, "2022-") {
					in.ServerKey = genSSKey(in.Cipher)
				}
			}
		}
		if !commit(w, func() {
			st.Password, st.Host, st.HostAuto, st.GHProxy = oldPw, oldHost, oldAuto, oldGH
			for _, in := range st.Inbounds {
				in.ServerKey = oldKeys[in.ID]
			}
		}) {
			return
		}
		writeJSON(w, 200, M{"ok": true})
	case "admin":
		var req struct{ User, Pass string }
		json.NewDecoder(r.Body).Decode(&req)
		req.User = strings.TrimSpace(req.User)
		if len(req.User) < 3 || len(req.User) > 32 || len(req.Pass) < 8 || len(req.Pass) > 64 {
			fail(w, errors.New("用户名 3-32 位，密码 8-64 个字符（字节）"))
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(req.Pass), bcrypt.DefaultCost)
		if err != nil {
			fail(w, err)
			return
		}
		stMu.Lock()
		old := st.Panel
		st.Panel.User, st.Panel.PassHash, st.Panel.SessionKey = req.User, string(h), randHex(32)
		err = saveState(st)
		if err != nil {
			st.Panel = old
		}
		stMu.Unlock()
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, M{"ok": true})
	case "cert":
		var req struct {
			Mode, Identifier, Challenge, CFToken, Email string
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			fail(w, err)
			return
		}
		req.Identifier = strings.ToLower(strings.Trim(strings.TrimSpace(req.Identifier), "[]"))
		if req.Identifier != "" && net.ParseIP(req.Identifier) == nil && !hostRe.MatchString(req.Identifier) {
			fail(w, errors.New("证书域名或 IP 无效"))
			return
		}
		if req.Challenge != "tls" && req.Challenge != "cf" {
			req.Challenge = "http"
		}
		stMu.Lock()
		if req.Mode != "acme" {
			req.Mode = "self"
		}
		if req.Identifier == "" {
			req.Identifier = st.Host
		}
		if req.CFToken == "" {
			req.CFToken = st.Cert.CFToken
		}
		changed := req.Identifier != st.Cert.Identifier || req.Mode != st.Cert.Mode
		st.Cert.Mode, st.Cert.Identifier, st.Cert.Challenge, st.Cert.CFToken, st.Cert.Email =
			req.Mode, req.Identifier, req.Challenge, req.CFToken, strings.TrimSpace(req.Email)
		if changed || req.Mode == "self" {
			st.Cert.Issued, st.Cert.NotAfter = false, time.Time{}
		}
		st.Cert.LastError, st.Cert.LastTry = "", time.Now()
		if net.ParseIP(req.Identifier) == nil {
			st.Domain = req.Identifier
		}
		saveState(st)
		mode := st.Cert.Mode
		stMu.Unlock()
		if mode == "self" {
			makeSelfSigned(req.Identifier)
			stMu.Lock()
			err := core.Apply(st)
			stMu.Unlock()
			if err != nil {
				fail(w, err)
				return
			}
			writeJSON(w, 200, M{"ok": true, "msg": "已生成自签证书"})
			return
		}
		go func() {
			if err := issueNow(); err != nil {
				core.log("[sbnode] 证书申请失败: " + err.Error())
			}
		}()
		writeJSON(w, 200, M{"ok": true, "msg": "已开始申请，约 10-60 秒，稍后刷新查看结果"})
	case "restart":
		stMu.Lock()
		err := core.Apply(st)
		stMu.Unlock()
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, M{"ok": true})
	case "update":
		stMu.Lock()
		proxy := st.GHProxy
		stMu.Unlock()
		ver, err := updateCore(proxy, core.log)
		if err != nil {
			fail(w, err)
			return
		}
		stMu.Lock()
		err = core.Apply(st)
		stMu.Unlock()
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, M{"ok": true, "msg": "内核版本 " + ver})
	case "resetsub":
		stMu.Lock()
		st.SubToken = randAlnum(24)
		saveState(st)
		stMu.Unlock()
		writeJSON(w, 200, M{"ok": true})
	case "export":
		stMu.Lock()
		defer stMu.Unlock()
		writeJSON(w, 200, M{"base64": base64Sub(st), "clash": clashConfig(st), "singbox": singboxClient(st)})
	default:
		writeJSON(w, 404, M{"error": "not found"})
	}
}

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func handleSub(w http.ResponseWriter, r *http.Request, token string) {
	stMu.Lock()
	defer stMu.Unlock()
	if len(st.SubToken) < 16 || !hmac.Equal([]byte(token), []byte(st.SubToken)) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Profile-Update-Interval", "24")
	t := r.URL.Query().Get("type")
	if t == "" {
		ua := strings.ToLower(r.UserAgent())
		if strings.Contains(ua, "clash") || strings.Contains(ua, "mihomo") || strings.Contains(ua, "stash") {
			t = "clash"
		}
	}
	switch t {
	case "clash":
		w.Header().Set("Content-Disposition", `attachment; filename="sbnode.yaml"`)
		w.Write([]byte(clashConfig(st)))
	case "singbox":
		w.Write([]byte(singboxClient(st)))
	default:
		w.Write([]byte(base64Sub(st)))
	}
}

func serve() error {
	s, err := loadState()
	if err != nil {
		return fmt.Errorf("读取配置失败（是否已安装？）: %w", err)
	}
	st = s
	serving = true
	os.MkdirAll(filepath.Join(baseDir, "bin"), 0755)
	// a cert damaged by a crash: replace with self-signed, and re-issue if ACME
	if _, err := tls.LoadX509KeyPair(filepath.Join(certDir, "cert.pem"), filepath.Join(certDir, "key.pem")); err != nil {
		fmt.Fprintln(os.Stderr, "证书文件不可用，重新生成自签证书:", err)
		makeSelfSigned(st.Cert.Identifier)
		if st.Cert.Issued {
			st.Cert.Issued, st.Cert.LastTry = false, time.Time{}
			saveState(st)
		}
	}
	if coreVersion() == "" {
		go recoverCore()
	}
	go followPublicIP()
	stMu.Lock()
	if err := core.Apply(st); err != nil {
		core.log("[sbnode] " + err.Error())
	}
	p := st.Panel
	stMu.Unlock()
	go certLoop()
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
		<-sig
		core.Stop()
		os.Exit(0)
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		path := r.URL.Path
		if strings.HasPrefix(path, "/s/") {
			handleSub(w, r, strings.TrimPrefix(path, "/s/"))
			return
		}
		if path == p.Path {
			http.Redirect(w, r, p.Path+"/", http.StatusFound)
			return
		}
		if !strings.HasPrefix(path, p.Path+"/") {
			http.NotFound(w, r)
			return
		}
		rest := strings.TrimPrefix(path, p.Path+"/")
		if rest == "" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Write(indexHTML)
			return
		}
		if strings.HasPrefix(rest, "api/") {
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			handleAPI(w, r, strings.TrimPrefix(rest, "api/"))
			return
		}
		http.NotFound(w, r)
	})
	srv := &http.Server{Handler: redirectPlain(mux),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second}
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", p.Port))
	if err != nil {
		return err
	}
	// One port serves both: TLS when the client starts a handshake, plain HTTP
	// otherwise. So a certificate issued later takes effect without a restart.
	plain, secure := newChanListener(ln), newChanListener(ln)
	pending := make(chan struct{}, 256) // connections still waiting for their first byte
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				plain.close(err)
				secure.close(err)
				return
			}
			select {
			case pending <- struct{}{}:
			default:
				c.Close()
				continue
			}
			go func() {
				defer func() { <-pending }()
				c.SetReadDeadline(time.Now().Add(10 * time.Second))
				br := bufio.NewReader(c)
				b, err := br.Peek(1)
				if err != nil {
					c.Close()
					return
				}
				c.SetReadDeadline(time.Time{})
				pc := &peekedConn{Conn: c, r: br}
				if b[0] == 0x16 {
					secure.ch <- pc
				} else {
					plain.ch <- pc
				}
			}()
		}
	}()
	var mu sync.Mutex
	var cached *tls.Certificate
	var mtime time.Time
	cfg := &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		fi, err := os.Stat(filepath.Join(certDir, "cert.pem"))
		if err == nil && (cached == nil || !fi.ModTime().Equal(mtime)) {
			c, err := tls.LoadX509KeyPair(filepath.Join(certDir, "cert.pem"), filepath.Join(certDir, "key.pem"))
			if err == nil {
				cached, mtime = &c, fi.ModTime()
			}
		}
		return cached, nil
	}}
	go srv.Serve(tls.NewListener(secure, cfg))
	return srv.Serve(plain)
}

// redirectPlain sends plain-HTTP visitors to HTTPS once a real certificate exists.
func redirectPlain(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stMu.Lock()
		issued := st.Cert.Issued
		stMu.Unlock()
		if r.TLS == nil && issued {
			http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusMovedPermanently)
			return
		}
		h.ServeHTTP(w, r)
	})
}

type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

type chanListener struct {
	net.Listener
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
	err  error
}

func newChanListener(l net.Listener) *chanListener {
	return &chanListener{Listener: l, ch: make(chan net.Conn), done: make(chan struct{})}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, l.err
	}
}

func (l *chanListener) close(err error) { l.once.Do(func() { l.err = err; close(l.done) }) }

// recoverCore re-downloads sing-box if the binary is missing or broken.
func recoverCore() {
	for wait := 10 * time.Second; ; wait = min(wait*2, 30*time.Minute) {
		stMu.Lock()
		proxy := st.GHProxy
		stMu.Unlock()
		if _, err := updateCore(proxy, core.log); err == nil {
			stMu.Lock()
			core.Apply(st)
			stMu.Unlock()
			return
		} else {
			core.log("[sbnode] 内核下载失败，稍后重试: " + err.Error())
		}
		time.Sleep(wait)
	}
}

// followPublicIP keeps share links valid on machines whose public IP changes
// after a reboot (common with NAT VPS). Only applies when no domain is used.
func followPublicIP() {
	time.Sleep(20 * time.Second)
	for {
		stMu.Lock()
		auto := st.HostAuto
		stMu.Unlock()
		if !auto {
			return
		}
		if ip := publicIP(); ip != "" {
			stMu.Lock()
			sameFamily := (net.ParseIP(ip).To4() != nil) == (net.ParseIP(st.Host).To4() != nil)
			if st.HostAuto && sameFamily && !net.ParseIP(ip).Equal(net.ParseIP(st.Host)) {
				core.log(fmt.Sprintf("[sbnode] 公网 IP 变化 %s -> %s，已更新节点地址", st.Host, ip))
				if st.Cert.Identifier == st.Host {
					st.Cert.Identifier = ip
					st.Cert.Issued, st.Cert.LastTry = false, time.Time{}
					if st.Cert.Mode != "acme" {
						makeSelfSigned(ip)
					} else {
						go issueNow()
					}
					core.Apply(st)
				}
				st.Host = ip
				saveState(st)
			}
			stMu.Unlock()
		}
		time.Sleep(time.Hour)
	}
}

func decodeB64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}
