#!/bin/bash
# 设备 ID + 访问密码端到端测试：起服务端 + 两台客户端（被控端在域 acme，控制端用全局令牌，互不同域），
# 在控制端的本机页面输入被控端的设备 ID 和临时密码，看到远程画面；再测永久密码、错误密码与远程终端。
# 用法：scripts/e2e/pw.sh（先 cd agent && cargo build）；SHOTS=目录 时保存截图
set -u
R=$(cd "$(dirname "$0")/../.." && pwd); T=$(mktemp -d); P=${PORT:-18090}
B="$R/agent/target/debug/rdesk-agent"
"$B" server -addr :$P -agent-token t -admin-pass pw -turn-port 0 -data "$T/domains.json" -allow-register > "$T/server.log" 2>&1 & S=$!
sleep 1
# 注册域 acme，拿到域设备注册令牌
J=$(mktemp)
curl -s -c "$J" -H 'Content-Type: application/json' -d '{"domain":"acme","username":"boss","password":"password1"}' http://127.0.0.1:$P/api/register > /dev/null
TOK=$(curl -s -b "$J" http://127.0.0.1:$P/api/domain | python3 -c 'import json,sys; print(json.load(sys.stdin)["enroll_token"])')
RDESK_TEST_PATTERN=1 RDESK_LAN=off RDESK_STATE="$T/a.json" "$B" run --server ws://127.0.0.1:$P --token "$TOK" --id target --name 被控机 --status-port 47821 > "$T/a.log" 2>&1 & A=$!
RDESK_TEST_PATTERN=1 RDESK_LAN=off RDESK_STATE="$T/b.json" "$B" run --server ws://127.0.0.1:$P --token t --id viewer --name 控制机 --status-port 47822 > "$T/b.log" 2>&1 & V=$!
sleep 3
node "$R/scripts/e2e/pw.js" 47821 47822; rc=$?
kill $S $A $V 2>/dev/null
[ $rc -ne 0 ] && echo "日志：$T"
exit $rc
