# sbnode — sing-box 一键节点 + 简易面板（个人自用）

- 内核：安装时自动下载 sing-box 最新版（全静态 musl 版，Debian/Ubuntu/CentOS/Alpine/OpenWrt 都能跑）
- 面板：单个 Go 程序（约 9MB），负责生成配置、守护 sing-box、申请/续期证书、出订阅
- 服务：自动识别 systemd / OpenRC / procd，都没有时用 nohup + cron 守护（NAT 小鸡、精简系统）

## 安装

```sh
curl -fsSL https://raw.githubusercontent.com/xiaofujie369/singbox-ziyong/main/install.sh -o install.sh && sh install.sh
```

没有 curl 的系统：`wget -O install.sh https://raw.githubusercontent.com/xiaofujie369/singbox-ziyong/main/install.sh && sh install.sh`

国内机：`GH_PROXY=https://ghfast.top sh install.sh`（GitHub 加速前缀，下载面板和内核都走它）

离线：把 Release 里对应架构的 `sbnode-linux-*` 和 `install.sh` 放到同一目录，运行 `sh install.sh`。

安装时依次询问：是否有域名 → 证书（Let's Encrypt：有域名签域名，没域名签本机 IP 的 6 天短期证书并自动续期；或者不申请，使用自签证书）→ 面板端口 → 协议（多选）→ 每个协议的端口。
面板路径、管理员用户名和密码都是随机生成的，密码只显示一次。

## 协议

VLESS（Reality/TLS/无，TCP/WS/gRPC/HTTPUpgrade，Vision）、VMess、Trojan（TLS/Reality）、Shadowsocks（2022 和经典加密方式）、Hysteria2（可选 Salamander 混淆）、TUIC v5、AnyTLS（TLS/Reality）、SOCKS5、HTTP。
所有协议共用一个节点密码（UUID，安装时随机生成，可在面板里修改）。

## 面板

节点增删改、启用/停用，一键复制分享链接；订阅（通用 Base64 / Clash Meta / sing-box），可重置订阅地址；证书重新申请；内核更新/重启；修改管理员账号；查看日志。
订阅地址 `http(s)://IP:面板端口/s/<token>`，加 `?type=clash` 或 `?type=singbox`。

## 断电 / 频繁重启

- systemd 下开机自启、崩溃后无限次自动重启；OpenRC / procd 同理；无 init 系统时用 cron 每分钟检查 + @reboot 拉起
- sing-box 由面板守护：意外退出 5 秒后自动拉起；面板退出时 sing-box 一起退出，不会残留占端口
- 配置写入带 fsync，并保留 `state.json.bak`；主文件损坏时自动从备份恢复
- 启动时证书文件损坏会自动换自签证书并重新申请，内核文件丢失会自动重新下载
- 没用域名时，重启后公网 IP 变了（NAT 机常见）会自动更新节点地址，IP 证书也会重新申请

## 命令

`sbnode info | passwd | update | restart | log | uninstall`

## 文件

`/etc/sbnode/state.json` 全部配置，`config.json` 生成的 sing-box 配置，`cert/` 证书，`bin/sing-box` 内核。

## 构建

```sh
for t in amd64: arm64: arm:7 386:; do a=${t%%:*}; v=${t##*:}; n=$a; [ $a = arm ] && n=armv7
  CGO_ENABLED=0 GOOS=linux GOARCH=$a GOARM=$v go build -trimpath -ldflags "-s -w -X main.version=1.0.0" -o dist/sbnode-linux-$n .; done
cp install.sh dist/
```
