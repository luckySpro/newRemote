#!/bin/bash
# 端到端对照测试：起服务端 + 测试图案 Agent，用 Playwright 跑登录/设备列表/WebRTC/JPEG/终端/登出。
# 用法：scripts/e2e/run.sh rust|go   （先 cd agent && cargo build；go 模式会编译 server/）
set -u
R=$(cd "$(dirname "$0")/../.." && pwd); T=$(mktemp -d); P=${PORT:-18080}
if [ "${1:-rust}" = go ]; then
  (cd "$R/server" && go build -o "$T/rdesk-server-go" .) || exit 1
  "$T/rdesk-server-go" -addr :$P -agent-token t -admin-pass pw -turn-port 0 > "$T/server.log" 2>&1 & S=$!
else
  cp "$R/agent/target/debug/rdesk-agent" "$T/rdesk-server"   # 以 rdesk-server 名称启动，同时验证 argv[0] 分派
  "$T/rdesk-server" -addr :$P -agent-token t -admin-pass pw -turn-port 0 > "$T/server.log" 2>&1 & S=$!
fi
sleep 1
RDESK_TEST_PATTERN=1 "$R/agent/target/debug/rdesk-agent" run --server ws://127.0.0.1:$P --token t --id test1 --name 测试机 > "$T/agent.log" 2>&1 & A=$!
sleep 2
node "$R/scripts/e2e/e2e.js" http://127.0.0.1:$P; rc=$?
kill $S $A 2>/dev/null
[ $rc -ne 0 ] && echo "日志：$T"
exit $rc
