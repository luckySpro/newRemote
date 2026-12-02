#!/bin/zsh
# 一键部署 rdesk-server 到云服务器（systemd 服务，开机自启）
cd "$(dirname "$0")"
HOST="${RDESK_HOST:-3.237.198.41}"
SSH_USER="${RDESK_SSH_USER:-admin}"

echo "目标服务器：$HOST"
echo "请把服务器私钥文件（.pem）拖进本窗口，然后按回车："
read -r KEY
KEY="${KEY%"${KEY##*[![:space:]]}"}"; KEY="${KEY#\'}"; KEY="${KEY%\'}"; KEY="${KEY//\\ / }"
[ -f "$KEY" ] || { echo "找不到私钥文件：$KEY"; read; exit 1; }
chmod 600 "$KEY" 2>/dev/null
SSH_OPTS=(-i "$KEY" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10)

echo "== 尝试 SSH 登录 =="
ARCH=""
for U in "$SSH_USER" ubuntu ec2-user debian centos root; do
  echo "尝试用户 $U …"
  if ARCH=$(ssh "${SSH_OPTS[@]}" -o BatchMode=yes "$U@$HOST" uname -m 2>/tmp/rdesk-ssh-err); then
    SSH_USER="$U"; echo "✅ 登录成功：$U"; break
  fi
  sed 's/^/   /' /tmp/rdesk-ssh-err | tail -2
  ARCH=""
done
[ -n "$ARCH" ] || { echo "❌ SSH 全部失败。请检查：安全组是否放行 TCP 22、私钥是否对应这台实例。"; read; exit 1; }
case "$ARCH" in x86_64) GOARCH=amd64;; aarch64|arm64) GOARCH=arm64;; *) echo "不支持的架构 $ARCH"; read; exit 1;; esac
echo "$ARCH → $GOARCH"

# 已部署过则沿用原有密码和令牌
mkdir -p logs
CRED=logs/cloud-credentials.txt
if [ -f "$CRED" ]; then source "$CRED"; fi
ADMIN_PASS="${ADMIN_PASS:-$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-16)}"
AGENT_TOKEN="${AGENT_TOKEN:-$(openssl rand -hex 16)}"

# 服务端程序：GitHub Actions / Release 中的 Rust 瘦服务端 rdesk-server-linux-<arch>，放到 deploy/ 目录
BIN="deploy/rdesk-server-linux-$GOARCH"
[ -f "$BIN" ] || { echo "找不到 $BIN：请从 GitHub Actions 构建产物或 Release 下载 rdesk-server-linux-$GOARCH 放到 deploy/"; read; exit 1; }
echo "== 上传程序 =="
scp "${SSH_OPTS[@]}" "$BIN" "$SSH_USER@$HOST:/tmp/rdesk-server" || { echo "上传失败"; read; exit 1; }

echo "== 安装服务 =="
ssh "${SSH_OPTS[@]}" "$SSH_USER@$HOST" sudo bash -s <<REMOTE
set -e
install -m 755 /tmp/rdesk-server /usr/local/bin/rdesk-server
mkdir -p /etc/rdesk
cat > /etc/rdesk/env <<ENV
RDESK_ADDR=:8080
RDESK_AGENT_TOKEN=$AGENT_TOKEN
RDESK_ADMIN_USER=admin
RDESK_ADMIN_PASS=$ADMIN_PASS
RDESK_TURN_PORT=3478
RDESK_RELAY_PORTS=49160-49200
RDESK_PUBLIC_IP=$HOST
RDESK_DATA=/var/lib/rdesk/domains.json
ENV
chmod 600 /etc/rdesk/env
cat > /etc/systemd/system/rdesk.service <<UNIT
[Unit]
Description=rdesk remote management server
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/rdesk/env
ExecStart=/usr/local/bin/rdesk-server
Restart=always
RestartSec=3
DynamicUser=yes
# 域数据（含密码哈希）持久化目录：/var/lib/rdesk，DynamicUser 下仅服务可写
StateDirectory=rdesk
StateDirectoryMode=0700
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable rdesk >/dev/null 2>&1
systemctl restart rdesk
sleep 2
systemctl is-active rdesk
journalctl -u rdesk -n 5 --no-pager
REMOTE
[ $? -eq 0 ] || { echo "安装失败"; read; exit 1; }

cat > "$CRED" <<C
HOST=$HOST
ADMIN_PASS=$ADMIN_PASS
AGENT_TOKEN=$AGENT_TOKEN
C
chmod 600 "$CRED"

echo
echo "================ 部署完成 ================"
echo "后台地址：http://$HOST:8080"
echo "账号：admin   密码：$ADMIN_PASS"
echo "Agent 令牌：$AGENT_TOKEN"
echo "（已保存到 logs/cloud-credentials.txt）"
echo "云防火墙需放行：TCP 8080，UDP 3478，UDP 49160-49200"
echo "接着双击 run-cloud.command，让本机 Agent 连到云端"
echo "=========================================="
read "?按回车关闭"
