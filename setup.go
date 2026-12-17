package main

import (
	"bufio"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const binPath = "/usr/local/bin/sbnode"

var tty *bufio.Reader

func ask(prompt, def string) string {
	if def != "" {
		fmt.Printf("%s [%s]: ", prompt, def)
	} else {
		fmt.Printf("%s: ", prompt)
	}
	line, _ := tty.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		return def
	}
	return line
}

func yes(prompt string, def bool) bool {
	d := "y/N"
	if def {
		d = "Y/n"
	}
	a := strings.ToLower(ask(prompt+" ("+d+")", ""))
	if a == "" {
		return def
	}
	return a == "y" || a == "yes"
}

func portFree(p int, udp bool) bool {
	if udp {
		c, err := net.ListenPacket("udp", fmt.Sprintf(":%d", p))
		if err != nil {
			return false
		}
		c.Close()
		return true
	}
	l, err := net.Listen("tcp", fmt.Sprintf(":%d", p))
	if err != nil {
		return false
	}
	l.Close()
	return true
}

func randPort(used map[int]bool, udp bool) int {
	for {
		p := 10000 + rand.IntN(50000)
		if !used[p] && portFree(p, udp) {
			return p
		}
	}
}

func askPort(prompt string, used map[int]bool, udp bool) int {
	def := randPort(used, udp)
	for {
		p, err := strconv.Atoi(ask(prompt, strconv.Itoa(def)))
		if err != nil || p < 1 || p > 65535 {
			fmt.Println("  端口无效")
			continue
		}
		if used[p] {
			fmt.Println("  端口已被本次安装使用")
			continue
		}
		if !portFree(p, udp) {
			fmt.Println("  端口已被其它程序占用")
			continue
		}
		used[p] = true
		return p
	}
}

func publicIP() string {
	cl := &http.Client{Timeout: 6 * time.Second}
	for _, u := range []string{"https://api.ipify.org", "https://ipv4.icanhazip.com", "https://4.ipw.cn", "https://api64.ipify.org", "https://ipv6.icanhazip.com"} {
		resp, err := cl.Get(u)
		if err != nil {
			continue
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 100))
		resp.Body.Close()
		ip := strings.TrimSpace(string(b))
		if net.ParseIP(ip) != nil {
			return ip
		}
	}
	return ""
}

type preset struct {
	label string
	in    Inbound
}

var presets = []preset{
	{"VLESS + Reality + Vision（推荐，不需要证书）", Inbound{Protocol: "vless", Security: "reality", Transport: "tcp", Flow: "xtls-rprx-vision"}},
	{"VLESS + WebSocket + TLS（可套 CDN）", Inbound{Protocol: "vless", Security: "tls", Transport: "ws"}},
	{"VMess + WebSocket + TLS", Inbound{Protocol: "vmess", Security: "tls", Transport: "ws"}},
	{"Trojan + TLS", Inbound{Protocol: "trojan", Security: "tls", Transport: "tcp"}},
	{"Shadowsocks 2022", Inbound{Protocol: "shadowsocks", Cipher: "2022-blake3-aes-128-gcm"}},
	{"Hysteria2（UDP）", Inbound{Protocol: "hysteria2"}},
	{"TUIC v5（UDP）", Inbound{Protocol: "tuic", CC: "bbr"}},
	{"AnyTLS + TLS", Inbound{Protocol: "anytls", Security: "tls"}},
	{"AnyTLS + Reality", Inbound{Protocol: "anytls", Security: "reality"}},
	{"SOCKS5", Inbound{Protocol: "socks"}},
	{"HTTP 代理", Inbound{Protocol: "http"}},
}

func setup() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("请用 root 运行")
	}
	f, err := os.Open("/dev/tty")
	if err != nil {
		f = os.Stdin
	}
	tty = bufio.NewReader(f)

	if old, err := loadState(); err == nil {
		fmt.Println("检测到已安装 sbnode。")
		fmt.Println("  1) 更新内核并重启（保留全部配置）")
		fmt.Println("  2) 全新安装（清空现有节点和配置）")
		fmt.Println("  0) 退出")
		switch ask("请选择", "1") {
		case "1":
			if _, err := updateCore(old.GHProxy, func(s string) { fmt.Println("  " + s) }); err != nil {
				return err
			}
			if err := installService(); err != nil {
				return err
			}
			st = old
			printInfo(old, "")
			return nil
		case "2":
			stopService()
			os.RemoveAll(baseDir)
		default:
			return nil
		}
	}

	os.MkdirAll(filepath.Join(baseDir, "bin"), 0755)
	os.Chmod(baseDir, 0700)
	s := &State{Password: newUUID(), SubToken: randAlnum(24)}

	fmt.Println("\n==== sbnode 安装 ====")
	fmt.Print("检测公网 IP ... ")
	ip := publicIP()
	fmt.Println(ip)
	if ip == "" {
		ip = ask("未能检测到公网 IP，请手动输入", "")
	}

	fmt.Print("检测 GitHub 连通性 ... ")
	if p := os.Getenv("GH_PROXY"); p != "" {
		s.GHProxy = p
		fmt.Println("使用加速", p)
	} else if _, err := latestTag(""); err != nil {
		fmt.Println("失败")
		s.GHProxy = ask("请输入 GitHub 加速前缀（直接回车用默认值，输入 - 表示直连）", "https://ghfast.top")
		if s.GHProxy == "-" {
			s.GHProxy = ""
		}
	} else {
		fmt.Println("正常")
	}

	// 1. domain
	s.Host, s.HostAuto = ip, true
	if yes("\n是否有解析到本机的域名", false) {
		d := strings.ToLower(ask("请输入域名", ""))
		if d != "" {
			s.Domain, s.Host, s.HostAuto = d, d, false
			if addrs, err := net.LookupHost(d); err != nil || !contains(addrs, ip) {
				fmt.Printf("  注意：%s 解析结果 %v 不含本机 IP %s（套了 CDN 或尚未生效），申请证书可能失败\n", d, addrs, ip)
			}
		}
	}

	// 2. certificate
	s.Cert.Identifier = s.Host
	fmt.Println("\n证书：")
	if s.Domain != "" {
		fmt.Println("  1) 为域名申请 Let's Encrypt 证书")
	} else {
		fmt.Println("  1) 为本机 IP 申请 Let's Encrypt 证书（6 天短期证书，自动续期）")
	}
	fmt.Println("  2) 不申请，使用自签证书（客户端需允许不安全证书；Reality 协议不受影响）")
	if ask("请选择", "1") == "1" {
		s.Cert.Mode = "acme"
		fmt.Println("验证方式：")
		fmt.Println("  1) HTTP-01（需要 80 端口空闲且外网可达）")
		fmt.Println("  2) TLS-ALPN-01（需要 443 端口空闲且外网可达）")
		if s.Domain != "" {
			fmt.Println("  3) Cloudflare DNS（NAT 机推荐，需要 API Token）")
		}
		switch ask("请选择", "1") {
		case "2":
			s.Cert.Challenge = "tls"
		case "3":
			if s.Domain != "" {
				s.Cert.Challenge = "cf"
				s.Cert.CFToken = ask("Cloudflare API Token（Zone.DNS 编辑权限）", "")
			}
		default:
			s.Cert.Challenge = "http"
		}
		s.Cert.Email = ask("邮箱（可留空）", "")
	} else {
		s.Cert.Mode = "self"
	}

	// 3. panel
	used := map[int]bool{}
	fmt.Println()
	s.Panel.Port = askPort("面板端口", used, false)
	s.Panel.Path = "/" + randAlnum(10)
	s.Panel.User = randAlnum(8)
	adminPass := randAlnum(16)
	h, _ := bcrypt.GenerateFromPassword([]byte(adminPass), bcrypt.DefaultCost)
	s.Panel.PassHash, s.Panel.SessionKey = string(h), randHex(32)

	// 4. protocols
	fmt.Println("\n选择要安装的协议（可多选，空格分隔；之后可在面板里增删）：")
	for i, p := range presets {
		fmt.Printf("  %2d) %s\n", i+1, p.label)
	}
	fmt.Println("   0) 先不装，进面板再加")
	var chosen []int
	for _, f := range strings.Fields(ask("请选择", "1 6")) {
		n, err := strconv.Atoi(f)
		if err == nil && n >= 1 && n <= len(presets) && !containsInt(chosen, n) {
			chosen = append(chosen, n)
		}
	}
	for _, n := range chosen {
		p := presets[n-1]
		in := p.in
		in.ID, in.Enabled = randHex(3), true
		in.Port = askPort(fmt.Sprintf("  %s 端口", p.label), used, network(in.Protocol) == "udp")
		if err := normalize(s, &in); err != nil {
			fmt.Println("  跳过:", err)
			continue
		}
		s.Inbounds = append(s.Inbounds, &in)
	}

	if err := saveState(s); err != nil {
		return err
	}
	st = s
	// if anything below fails, drop the half-written install so a rerun starts
	// fresh (and prints a new admin password) instead of offering "update"
	done := false
	defer func() {
		if !done {
			os.Remove(statePath)
			os.Remove(statePath + ".bak")
		}
	}()

	fmt.Println("\n下载 sing-box 最新内核 ...")
	if _, err := updateCore(s.GHProxy, func(l string) { fmt.Println("  " + l) }); err != nil {
		return fmt.Errorf("内核下载失败: %w", err)
	}

	if s.Cert.Mode == "acme" {
		fmt.Printf("申请证书 %s（%s 验证）...\n", s.Cert.Identifier, s.Cert.Challenge)
		if err := issueNow(); err != nil {
			fmt.Println("  证书申请失败，先使用自签证书，面板会每 3 小时自动重试：")
			fmt.Println("  " + err.Error())
		} else {
			fmt.Println("  成功，有效期至", st.Cert.NotAfter.Format("2006-01-02 15:04"))
		}
	} else {
		makeSelfSigned(s.Cert.Identifier)
	}

	// validate config once before starting the service
	if b, n := buildConfig(st); n > 0 {
		if err := checkConfig(b); err != nil {
			return err
		}
	}
	for _, in := range st.Inbounds {
		openPorts(in.Port, network(in.Protocol))
	}
	openPort(st.Panel.Port, "tcp")

	if err := installService(); err != nil {
		return err
	}
	done = true
	time.Sleep(time.Second)
	printInfo(st, adminPass)
	return nil
}

func contains(a []string, s string) bool {
	for _, x := range a {
		if x == s {
			return true
		}
	}
	return false
}

func containsInt(a []int, n int) bool {
	for _, x := range a {
		if x == n {
			return true
		}
	}
	return false
}

func printInfo(s *State, adminPass string) {
	fmt.Println("\n========================================")
	fmt.Println(" 面板地址:", panelURL(s))
	fmt.Println(" 用户名:  ", s.Panel.User)
	if adminPass != "" {
		fmt.Println(" 密码:    ", adminPass)
		fmt.Println(" （密码只显示这一次，忘记请运行 sbnode passwd 重置）")
	} else {
		fmt.Println(" 密码:     忘记请运行 sbnode passwd 重置")
	}
	fmt.Println(" 订阅地址:", subURL(s))
	fmt.Println("           Clash: 加 ?type=clash   sing-box: 加 ?type=singbox")
	fmt.Println(" 节点密码:", s.Password)
	if s.Cert.Mode == "acme" && !s.Cert.Issued {
		fmt.Println(" 证书:     暂用自签（Let's Encrypt 申请未成功，会自动重试）")
	}
	fmt.Println("----------------------------------------")
	for _, in := range s.Inbounds {
		fmt.Println(shareLink(s, in))
	}
	fmt.Println("========================================")
	fmt.Println(" 命令: sbnode info | passwd | update | restart | log | uninstall")
}

// ---------- service management ----------

func initSystem() string {
	if fi, err := os.Stat("/run/systemd/system"); err == nil && fi.IsDir() {
		return "systemd"
	}
	if _, err := exec.LookPath("openrc-run"); err == nil {
		return "openrc"
	}
	if _, err := os.Stat("/sbin/openrc-run"); err == nil {
		return "openrc"
	}
	if _, err := os.Stat("/sbin/procd"); err == nil {
		return "procd"
	}
	return "nohup"
}

const systemdUnit = `[Unit]
Description=sbnode (sing-box + panel)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/local/bin/sbnode serve
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
`

const openrcScript = `#!/sbin/openrc-run
name="sbnode"
command="/usr/local/bin/sbnode"
command_args="serve"
supervisor="supervise-daemon"
respawn_delay=3
output_log="/var/log/sbnode.log"
error_log="/var/log/sbnode.log"
depend() { need net; after firewall; }
`

const procdScript = `#!/bin/sh /etc/rc.common
START=99
USE_PROCD=1
start_service() {
	procd_open_instance
	procd_set_param command /usr/local/bin/sbnode serve
	procd_set_param respawn 3600 3 0
	procd_set_param stdout 1
	procd_set_param stderr 1
	procd_close_instance
}
`

const nohupScript = `#!/bin/sh
# started by cron every minute; does nothing if already running
pidf=/var/run/sbnode.pid
# after a reboot the old pid may belong to another process: check the cmdline too
if [ -f $pidf ] && grep -q "sbnode" "/proc/$(cat $pidf)/cmdline" 2>/dev/null; then exit 0; fi
nohup /usr/local/bin/sbnode serve >>/var/log/sbnode.log 2>&1 &
echo $! > $pidf
`

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func installService() error {
	is := initSystem()
	os.WriteFile(filepath.Join(baseDir, "init"), []byte(is), 0600)
	fmt.Println("服务管理:", is)
	switch is {
	case "systemd":
		os.WriteFile("/etc/systemd/system/sbnode.service", []byte(systemdUnit), 0644)
		run("systemctl", "daemon-reload")
		run("systemctl", "enable", "sbnode")
		return run("systemctl", "restart", "sbnode")
	case "openrc":
		os.WriteFile("/etc/init.d/sbnode", []byte(openrcScript), 0755)
		run("rc-update", "add", "sbnode", "default")
		return run("rc-service", "sbnode", "restart")
	case "procd":
		os.WriteFile("/etc/init.d/sbnode", []byte(procdScript), 0755)
		run("/etc/init.d/sbnode", "enable")
		return run("/etc/init.d/sbnode", "restart")
	default:
		sp := filepath.Join(baseDir, "run.sh")
		os.WriteFile(sp, []byte(nohupScript), 0755)
		cron := exec.Command("sh", "-c", `(crontab -l 2>/dev/null | grep -v sbnode/run.sh; echo "* * * * * `+sp+`"; echo "@reboot sleep 5; `+sp+`") | crontab -`)
		if err := cron.Run(); err != nil {
			fmt.Println("  警告：写入 crontab 失败，重启后需手动运行", sp)
		}
		stopService()
		return run("sh", sp)
	}
}

func stopService() {
	b, _ := os.ReadFile(filepath.Join(baseDir, "init"))
	switch string(b) {
	case "systemd":
		run("systemctl", "stop", "sbnode")
	case "openrc":
		run("rc-service", "sbnode", "stop")
	case "procd":
		run("/etc/init.d/sbnode", "stop")
	case "nohup":
		if p, err := os.ReadFile("/var/run/sbnode.pid"); err == nil {
			pid := strings.TrimSpace(string(p))
			// the pid file may be stale after a reboot: only kill our own process
			if cl, err := os.ReadFile("/proc/" + pid + "/cmdline"); err == nil && strings.Contains(string(cl), "sbnode") {
				exec.Command("kill", pid).Run()
				for i := 0; i < 50 && exec.Command("kill", "-0", pid).Run() == nil; i++ {
					time.Sleep(100 * time.Millisecond)
				}
			}
		}
	}
}

func restartService() error {
	b, _ := os.ReadFile(filepath.Join(baseDir, "init"))
	switch string(b) {
	case "systemd":
		return run("systemctl", "restart", "sbnode")
	case "openrc":
		return run("rc-service", "sbnode", "restart")
	case "procd":
		return run("/etc/init.d/sbnode", "restart")
	default:
		stopService()
		time.Sleep(time.Second)
		return run("sh", filepath.Join(baseDir, "run.sh"))
	}
}

func uninstall() {
	tty = bufio.NewReader(os.Stdin)
	if !yes("确认卸载 sbnode（删除 sing-box、面板和全部配置）", false) {
		return
	}
	stopService()
	b, _ := os.ReadFile(filepath.Join(baseDir, "init"))
	switch string(b) {
	case "systemd":
		run("systemctl", "disable", "sbnode")
		os.Remove("/etc/systemd/system/sbnode.service")
		run("systemctl", "daemon-reload")
	case "openrc":
		run("rc-update", "del", "sbnode", "default")
		os.Remove("/etc/init.d/sbnode")
	case "procd":
		run("/etc/init.d/sbnode", "disable")
		os.Remove("/etc/init.d/sbnode")
	default:
		exec.Command("sh", "-c", `crontab -l 2>/dev/null | grep -v sbnode/run.sh | crontab -`).Run()
	}
	os.RemoveAll(baseDir)
	os.Remove(binPath)
	os.Remove("/usr/bin/sbnode")
	fmt.Println("已卸载")
}
