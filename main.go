package main

import (
	_ "golang.org/x/crypto/x509roots/fallback"

	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

func usage() {
	fmt.Print(`sbnode - sing-box 节点 + 简易面板

  sbnode setup      交互式安装 / 更新
  sbnode info       显示面板地址、订阅地址和节点链接
  sbnode passwd     重置面板管理员用户名和密码（随机）
  sbnode update     更新 sing-box 内核到最新版
  sbnode restart    重启服务
  sbnode log        查看最近日志
  sbnode uninstall  卸载
  sbnode serve      运行面板（由系统服务调用）
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		return
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve()
	case "setup", "install":
		err = setup()
	case "info":
		var s *State
		if s, err = loadState(); err == nil {
			st = s
			printInfo(s, "")
		}
	case "passwd":
		var s *State
		if s, err = loadState(); err == nil {
			st = s
			pass := randAlnum(16)
			h, _ := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
			s.Panel.User = randAlnum(8)
			s.Panel.PassHash, s.Panel.SessionKey = string(h), randHex(32)
			if err = saveState(s); err == nil {
				err = restartService()
				printInfo(s, pass)
			}
		}
	case "update":
		var s *State
		if s, err = loadState(); err == nil {
			if _, err = updateCore(s.GHProxy, func(l string) { fmt.Println(l) }); err == nil {
				err = restartService()
			}
		}
	case "restart":
		err = restartService()
	case "log", "logs":
		b, _ := os.ReadFile(baseDir + "/init")
		switch strings.TrimSpace(string(b)) {
		case "systemd":
			err = run("journalctl", "-u", "sbnode", "-n", "100", "--no-pager")
		case "procd":
			err = run("logread", "-e", "sbnode")
		default:
			err = run("tail", "-n", "100", "/var/log/sbnode.log")
		}
	case "uninstall":
		uninstall()
	case "version", "-v":
		fmt.Println("sbnode", version, "| sing-box", coreVersion())
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		os.Exit(1)
	}
}
