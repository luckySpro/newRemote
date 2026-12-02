#!/bin/bash
# 端到端对照测试：起服务端 + 测试图案 Agent，用 Playwright 跑登录/设备列表/WebRTC/JPEG/终端/登出。
# 用法：scripts/e2e/run.sh rust|go（另含域流程：网页注册域、域设备接入、域隔离、邀请加入；远程状态面板、活动会话、Agent 本机状态页）   （先 cd agent && cargo build；go 模式会编译 server/）
# 环境变量：RELAY=1 开启 TURN 并测 ?relay；TLS=1 用自签证书走 HTTPS（Agent 不信任自签证书，只测网页登录）
set -u
R=$(cd "$(dirname "$0")/../.." && pwd); T=$(mktemp -d); P=${PORT:-18080}; STATUS_PORT=${STATUS_PORT:-47811}
ARGS="-addr :$P -agent-token t -admin-pass pw -turn-port 0 -data $T/domains.json"; SCHEME=http
if [ -n "${RELAY:-}" ]; then ARGS="-addr :$P -agent-token t -admin-pass pw -data $T/domains.json -turn-port 13478 -public-ip 127.0.0.1 -relay-ports 49160-49200"; fi
if [ -n "${TLS:-}" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/key.pem" -out "$T/cert.pem" -days 1 -subj /CN=localhost 2>/dev/null
  ARGS="$ARGS -tls-cert $T/cert.pem -tls-key $T/key.pem"; SCHEME=https
fi
if [ "${1:-rust}" = go ]; then
  (cd "$R/server" && go build -o "$T/rdesk-server-go" .) || exit 1
  "$T/rdesk-server-go" $ARGS > "$T/server.log" 2>&1 & S=$!
else
  cp "${SERVER_BIN:-$R/agent/target/debug/rdesk-agent}" "$T/rdesk-server"   # 以 rdesk-server 名称启动，同时验证 argv[0] 分派；SERVER_BIN 可指定瘦服务端
  "$T/rdesk-server" $ARGS > "$T/server.log" 2>&1 & S=$!
fi
sleep 1
RDESK_TEST_PATTERN=1 RDESK_STATE="$T/agent-state.json" "$R/agent/target/debug/rdesk-agent" run --server $( [ $SCHEME = https ] && echo wss || echo ws )://127.0.0.1:$P --token t --id test1 --name 测试机 --status-port $STATUS_PORT > "$T/agent.log" 2>&1 & A=$!
sleep 2
E2E_TMP="$T" E2E_SERVER=${1:-rust} STATUS_PORT=$STATUS_PORT AGENT_BIN="$R/agent/target/debug/rdesk-agent" node "$R/scripts/e2e/e2e.js" $SCHEME://127.0.0.1:$P; rc=$?
kill $S $A 2>/dev/null
[ $rc -ne 0 ] && echo "日志：$T"
exit $rc
