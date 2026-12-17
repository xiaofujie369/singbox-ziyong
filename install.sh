#!/bin/sh
# sbnode 一键安装：sing-box 最新内核 + 简易管理面板
# 用法：sh install.sh            （国内机可加 GH_PROXY=https://ghfast.top sh install.sh）
# 支持 Debian / Ubuntu / CentOS / Alpine / OpenWrt 等，amd64 / arm64 / armv7 / 386
set -e

REPO="${SBNODE_REPO:-xiaofujie369/singbox-ziyong}"
BASE_URL="${SBNODE_URL:-https://github.com/$REPO/releases/latest/download}"

red() { printf '\033[31m%s\033[0m\n' "$*"; }
info() { printf '\033[36m%s\033[0m\n' "$*"; }

[ "$(id -u)" = "0" ] || { red "请用 root 运行"; exit 1; }

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  armv7*|armv8l) ARCH=armv7 ;;
  i386|i686) ARCH=386 ;;
  *) red "不支持的架构: $(uname -m)"; exit 1 ;;
esac

install_pkg() { # 逐个安装，某个包名在该发行版不存在也不影响其它
  for p in "$@"; do
    if command -v apt-get >/dev/null 2>&1; then
      [ -n "$APT_UPDATED" ] || { apt-get update -y >/dev/null 2>&1; APT_UPDATED=1; }
      apt-get install -y "$p" >/dev/null 2>&1
    elif command -v apk >/dev/null 2>&1; then apk add --no-cache "$p" >/dev/null 2>&1
    elif command -v dnf >/dev/null 2>&1; then dnf install -y "$p" >/dev/null 2>&1
    elif command -v yum >/dev/null 2>&1; then yum install -y "$p" >/dev/null 2>&1
    elif command -v opkg >/dev/null 2>&1; then opkg update >/dev/null 2>&1; opkg install "$p" >/dev/null 2>&1
    fi || true
    if command -v crontab >/dev/null 2>&1 && [ "$p" = cron ]; then break; fi
  done
  return 0
}

fetch() { # url dest
  if command -v curl >/dev/null 2>&1; then curl -fL --retry 3 --connect-timeout 15 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then wget -q -T 30 -O "$2" "$1"
  else return 1; fi
}

if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
  info "安装 curl ..."
  install_pkg curl ca-certificates
fi
# 证书库缺失时安装（面板自身内置根证书，这里只为 curl/wget）
[ -d /etc/ssl/certs ] || install_pkg ca-certificates
# 没有 cron 的精简系统用 nohup 方式时需要 crontab
if [ ! -d /run/systemd/system ] && ! command -v openrc-run >/dev/null 2>&1 && [ ! -x /sbin/procd ]; then
  command -v crontab >/dev/null 2>&1 || install_pkg cron cronie
fi

mkdir -p /usr/local/bin
NAME="sbnode-linux-$ARCH"
DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd || echo .)"
if [ -f "$DIR/$NAME" ]; then
  info "使用本地文件 $DIR/$NAME"
  cp "$DIR/$NAME" /usr/local/bin/sbnode.new
else
  URL="$BASE_URL/$NAME"
  [ -n "$GH_PROXY" ] && case "$URL" in https://github.com/*) URL="${GH_PROXY%/}/$URL" ;; esac
  info "下载 $URL"
  fetch "$URL" /usr/local/bin/sbnode.new || { red "下载失败；国内机请加 GH_PROXY=https://ghfast.top 再试"; exit 1; }
fi
chmod +x /usr/local/bin/sbnode.new
/usr/local/bin/sbnode.new version >/dev/null 2>&1 || { red "下载的文件无法运行"; rm -f /usr/local/bin/sbnode.new; exit 1; }
mv -f /usr/local/bin/sbnode.new /usr/local/bin/sbnode
[ -e /usr/bin/sbnode ] || ln -s /usr/local/bin/sbnode /usr/bin/sbnode 2>/dev/null || true

# 面板程序自己读取 /dev/tty，curl | sh 方式也能交互
exec /usr/local/bin/sbnode setup
