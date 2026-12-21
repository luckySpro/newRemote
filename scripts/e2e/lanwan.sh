#!/bin/bash
# WAN/LAN 私有服务器选路：局域网入口可达时 Agent 应连局域网，并在状态里标明路径。
# 用法：scripts/e2e/lanwan.sh    （先 cd agent && cargo build）
set -u
R=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d)
WAN_PORT=${WAN_PORT:-18081}
LAN_PORT=${LAN_PORT:-18082}
STATUS_PORT=${STATUS_PORT:-47821}
BIN=${SERVER_BIN:-$R/agent/target/debug/rdesk-agent}
KEY=lanwan-test-key

"$BIN" server -addr :$WAN_PORT -agent-token t -admin-pass pw -turn-port 0 -data "$T/wan/domains.json" \
  -cluster-key "$KEY" -node-name wan -node-url "ws://127.0.0.1:$WAN_PORT" -node-scope wan \
  > "$T/wan.log" 2>&1 &
W=$!
"$BIN" server -addr :$LAN_PORT -agent-token t -admin-pass pw -turn-port 0 -data "$T/lan/domains.json" \
  -cluster-key "$KEY" -node-name lan -node-url "ws://127.0.0.1:$LAN_PORT" \
  -lan-url "ws://127.0.0.1:$LAN_PORT" -node-scope both -peers "ws://127.0.0.1:$WAN_PORT" \
  > "$T/lan.log" 2>&1 &
L=$!
sleep 1

# 公网写在 --server，局域网写在 --lan-server；两者都在本机，应优先局域网
RDESK_TEST_PATTERN=1 RDESK_STATE="$T/agent-state.json" "$BIN" run \
  --server "ws://127.0.0.1:$WAN_PORT" --lan-server "ws://127.0.0.1:$LAN_PORT" \
  --token t --id lanwan1 --name 选路测试 --status-port $STATUS_PORT \
  > "$T/agent.log" 2>&1 &
A=$!

ok=0
for i in $(seq 1 40); do
  js=$(curl -fsS "http://127.0.0.1:$STATUS_PORT/status.json" 2>/dev/null || true)
  echo "$js" | grep -q "\"online\":true" || { sleep 0.25; continue; }
  echo "$js" | grep -q "127.0.0.1:$LAN_PORT" && echo "$js" | grep -q '"path":"lan"' && ok=1 && break
  sleep 0.25
done

# 管理后台能读到局域网路径；ping 免登录
curl -fsS "http://127.0.0.1:$LAN_PORT/api/ping" | grep -q rdesk || ok=0

kill $W $L $A 2>/dev/null
if [ $ok -eq 1 ]; then
  echo "lanwan: 通过（Agent 走局域网 ws://127.0.0.1:$LAN_PORT）"
  rm -rf "$T"
  exit 0
fi
echo "lanwan: 失败"
echo "---- agent ----"; cat "$T/agent.log"
echo "---- lan ----"; cat "$T/lan.log"
echo "---- wan ----"; cat "$T/wan.log"
echo "日志目录 $T"
exit 1
