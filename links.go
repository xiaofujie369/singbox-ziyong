package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

func hostPort(h string, p int) string { return net.JoinHostPort(h, strconv.Itoa(p)) }

func linkName(s *State, in *Inbound) string {
	if in.Name != "" {
		return in.Name
	}
	n := in.Protocol
	if in.Transport != "" && in.Transport != "tcp" {
		n += "-" + in.Transport
	}
	if in.Security == "reality" {
		n += "-reality"
	}
	return fmt.Sprintf("%s-%d", n, in.Port)
}

func usesTLS(in *Inbound) bool {
	switch in.Protocol {
	case "hysteria2", "tuic":
		return true
	}
	return in.Security == "tls"
}

func shareLink(s *State, in *Inbound) string {
	pw, host, name := s.Password, s.Host, url.PathEscape(linkName(s, in))
	insecure := !s.Cert.Issued
	sni := s.Cert.Identifier
	q := url.Values{}
	addTLS := func(insecureKey string) {
		switch in.Security {
		case "tls":
			q.Set("security", "tls")
			if sni != "" {
				q.Set("sni", sni)
			}
			if insecure {
				q.Set(insecureKey, "1")
			}
		case "reality":
			q.Set("security", "reality")
			q.Set("sni", in.RealitySNI)
			q.Set("pbk", in.RealityPub)
			q.Set("sid", in.ShortID)
			q.Set("fp", "chrome")
		}
	}
	addTransport := func() {
		t := in.Transport
		if t == "" {
			t = "tcp"
		}
		q.Set("type", t)
		switch t {
		case "ws", "httpupgrade":
			q.Set("path", in.Path)
		case "grpc":
			q.Set("serviceName", in.Path)
		}
	}
	switch in.Protocol {
	case "vless":
		q.Set("encryption", "none")
		addTransport()
		addTLS("allowInsecure")
		if in.Flow != "" {
			q.Set("flow", in.Flow)
		}
		return fmt.Sprintf("vless://%s@%s?%s#%s", pw, hostPort(host, in.Port), q.Encode(), name)
	case "trojan":
		addTransport()
		addTLS("allowInsecure")
		return fmt.Sprintf("trojan://%s@%s?%s#%s", url.PathEscape(pw), hostPort(host, in.Port), q.Encode(), name)
	case "anytls":
		addTLS("insecure")
		return fmt.Sprintf("anytls://%s@%s?%s#%s", url.PathEscape(pw), hostPort(host, in.Port), q.Encode(), name)
	case "vmess":
		v := map[string]string{"v": "2", "ps": linkName(s, in), "add": host, "port": strconv.Itoa(in.Port),
			"id": pw, "aid": "0", "scy": "auto", "net": "tcp", "type": "none", "path": "", "tls": ""}
		if in.Transport != "" && in.Transport != "tcp" {
			v["net"] = in.Transport
			v["path"] = in.Path
		}
		if in.Security == "tls" {
			v["tls"] = "tls"
			v["sni"] = sni
			if insecure {
				v["allowInsecure"] = "1"
			}
		}
		b, _ := json.Marshal(v)
		return "vmess://" + base64.StdEncoding.EncodeToString(b)
	case "shadowsocks":
		// SIP002: legacy ciphers use base64 userinfo, AEAD-2022 uses percent-encoding
		ui := base64.RawURLEncoding.EncodeToString([]byte(in.Cipher + ":" + ssPassword(s, in)))
		if strings.HasPrefix(in.Cipher, "2022-") {
			ui = url.QueryEscape(in.Cipher) + ":" + url.QueryEscape(ssPassword(s, in))
		}
		return fmt.Sprintf("ss://%s@%s#%s", ui, hostPort(host, in.Port), name)
	case "hysteria2":
		if sni != "" {
			q.Set("sni", sni)
		}
		if insecure {
			q.Set("insecure", "1")
		}
		if in.Obfs {
			q.Set("obfs", "salamander")
			q.Set("obfs-password", in.ObfsPassword)
		}
		return fmt.Sprintf("hysteria2://%s@%s/?%s#%s", url.PathEscape(pw), hostPort(host, in.Port), q.Encode(), name)
	case "tuic":
		q.Set("congestion_control", in.CC)
		q.Set("alpn", "h3")
		if sni != "" {
			q.Set("sni", sni)
		}
		if insecure {
			q.Set("allow_insecure", "1")
		}
		return fmt.Sprintf("tuic://%s:%s@%s?%s#%s", pw, url.PathEscape(pw), hostPort(host, in.Port), q.Encode(), name)
	case "socks":
		return fmt.Sprintf("socks://%s@%s#%s", base64.StdEncoding.EncodeToString([]byte("user:"+pw)), hostPort(host, in.Port), name)
	case "http":
		return fmt.Sprintf("http://user:%s@%s#%s", url.PathEscape(pw), hostPort(host, in.Port), name)
	}
	return ""
}

// ---------- Clash Meta (mihomo) ----------

func clashProxy(s *State, in *Inbound) M {
	p := M{"name": linkName(s, in), "server": s.Host, "port": in.Port, "udp": true}
	sni := s.Cert.Identifier
	insecure := !s.Cert.Issued
	tlsOpts := func() {
		switch in.Security {
		case "tls":
			p["tls"] = true
			if sni != "" {
				p["servername"] = sni
			}
			p["skip-cert-verify"] = insecure
		case "reality":
			p["tls"] = true
			p["servername"] = in.RealitySNI
			p["client-fingerprint"] = "chrome"
			p["reality-opts"] = M{"public-key": in.RealityPub, "short-id": in.ShortID}
		}
	}
	trOpts := func() {
		switch in.Transport {
		case "ws":
			p["network"] = "ws"
			p["ws-opts"] = M{"path": in.Path}
		case "httpupgrade":
			p["network"] = "ws"
			p["ws-opts"] = M{"path": in.Path, "v2ray-http-upgrade": true}
		case "grpc":
			p["network"] = "grpc"
			p["grpc-opts"] = M{"grpc-service-name": in.Path}
		}
	}
	pw := s.Password
	switch in.Protocol {
	case "vless":
		p["type"], p["uuid"] = "vless", pw
		if in.Flow != "" {
			p["flow"] = in.Flow
		}
		trOpts()
		tlsOpts()
	case "vmess":
		p["type"], p["uuid"], p["alterId"], p["cipher"] = "vmess", pw, 0, "auto"
		trOpts()
		tlsOpts()
	case "trojan":
		p["type"], p["password"] = "trojan", pw
		trOpts()
		tlsOpts()
		if sni != "" && in.Security == "tls" {
			p["sni"] = sni
		}
	case "anytls":
		p["type"], p["password"] = "anytls", pw
		tlsOpts()
		if in.Security == "tls" && sni != "" {
			p["sni"] = sni
		}
	case "shadowsocks":
		p["type"], p["cipher"], p["password"] = "ss", in.Cipher, ssPassword(s, in)
	case "hysteria2":
		p["type"], p["password"] = "hysteria2", pw
		if sni != "" {
			p["sni"] = sni
		}
		p["skip-cert-verify"] = insecure
		if in.Obfs {
			p["obfs"], p["obfs-password"] = "salamander", in.ObfsPassword
		}
	case "tuic":
		p["type"], p["uuid"], p["password"] = "tuic", pw, pw
		p["congestion-controller"] = in.CC
		p["alpn"] = []string{"h3"}
		if sni != "" {
			p["sni"] = sni
		}
		p["skip-cert-verify"] = insecure
	case "socks":
		p["type"], p["username"], p["password"] = "socks5", "user", pw
	case "http":
		p["type"], p["username"], p["password"] = "http", "user", pw
		delete(p, "udp")
	}
	return p
}

// JSON is valid YAML, so each proxy is emitted as a JSON flow mapping.
func clashConfig(s *State) string {
	var sb strings.Builder
	sb.WriteString("mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: warning\nipv6: true\n")
	sb.WriteString("dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver:\n    - https://1.1.1.1/dns-query\n    - https://dns.google/dns-query\n")
	names := []string{}
	var proxies []string
	seen := map[string]bool{"节点选择": true, "自动选择": true, "DIRECT": true, "REJECT": true}
	for _, in := range s.Inbounds {
		if !in.Enabled {
			continue
		}
		p := clashProxy(s, in)
		n := p["name"].(string)
		for seen[n] {
			n += "-" + in.ID
		}
		seen[n], p["name"] = true, n
		b, _ := json.Marshal(p)
		proxies = append(proxies, "  - "+string(b)+"\n")
		names = append(names, n)
	}
	if len(proxies) == 0 {
		sb.WriteString("proxies: []\n")
	} else {
		sb.WriteString("proxies:\n" + strings.Join(proxies, ""))
	}
	nb, _ := json.Marshal(append([]string{"自动选择"}, append(names, "DIRECT")...))
	ab, _ := json.Marshal(names)
	sb.WriteString("proxy-groups:\n")
	sb.WriteString(`  - {"name":"节点选择","type":"select","proxies":` + string(nb) + "}\n")
	if len(names) == 0 {
		ab = []byte(`["DIRECT"]`)
	}
	sb.WriteString(`  - {"name":"自动选择","type":"url-test","url":"https://www.gstatic.com/generate_204","interval":300,"proxies":` + string(ab) + "}\n")
	sb.WriteString("rules:\n  - GEOIP,LAN,DIRECT,no-resolve\n  - GEOSITE,CN,DIRECT\n  - GEOIP,CN,DIRECT\n  - MATCH,节点选择\n")
	return sb.String()
}

// ---------- sing-box client (outbounds only, for import) ----------

func singboxOutbound(s *State, in *Inbound) M {
	o := M{"tag": linkName(s, in), "server": s.Host, "server_port": in.Port}
	sni := s.Cert.Identifier
	tls := func(alpn ...string) M {
		t := M{"enabled": true, "insecure": !s.Cert.Issued}
		if sni != "" {
			t["server_name"] = sni
		}
		if len(alpn) > 0 {
			t["alpn"] = alpn
		}
		return t
	}
	sec := func() {
		switch in.Security {
		case "tls":
			o["tls"] = tls()
		case "reality":
			o["tls"] = M{"enabled": true, "server_name": in.RealitySNI,
				"utls":    M{"enabled": true, "fingerprint": "chrome"},
				"reality": M{"enabled": true, "public_key": in.RealityPub, "short_id": in.ShortID}}
		}
	}
	tr := func() {
		if t := transportBlock(in); t != nil {
			o["transport"] = t
		}
	}
	pw := s.Password
	o["type"] = in.Protocol
	switch in.Protocol {
	case "vless":
		o["uuid"] = pw
		if in.Flow != "" {
			o["flow"] = in.Flow
		}
		tr()
		sec()
	case "vmess":
		o["uuid"], o["security"] = pw, "auto"
		tr()
		sec()
	case "trojan":
		o["password"] = pw
		tr()
		sec()
	case "anytls":
		o["password"] = pw
		sec()
	case "shadowsocks":
		o["method"], o["password"] = in.Cipher, ssPassword(s, in)
	case "hysteria2":
		o["password"] = pw
		if in.Obfs {
			o["obfs"] = M{"type": "salamander", "password": in.ObfsPassword}
		}
		o["tls"] = tls("h3")
	case "tuic":
		o["uuid"], o["password"], o["congestion_control"] = pw, pw, in.CC
		o["tls"] = tls("h3")
	case "socks":
		o["username"], o["password"] = "user", pw
	case "http":
		o["username"], o["password"] = "user", pw
	}
	return o
}

func singboxClient(s *State) string {
	outs := []M{}
	seen := map[string]bool{}
	for _, in := range s.Inbounds {
		if in.Enabled {
			o := singboxOutbound(s, in)
			for seen[o["tag"].(string)] {
				o["tag"] = o["tag"].(string) + "-" + in.ID
			}
			seen[o["tag"].(string)] = true
			outs = append(outs, o)
		}
	}
	b, _ := json.MarshalIndent(M{"outbounds": outs}, "", "  ")
	return string(b)
}

func base64Sub(s *State) string {
	var lines []string
	for _, in := range s.Inbounds {
		if in.Enabled {
			lines = append(lines, shareLink(s, in))
		}
	}
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n")))
}
