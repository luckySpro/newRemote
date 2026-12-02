#!/bin/zsh
# 启动服务端 + Agent，并打开管理后台（账号 admin / 密码 rdesk2026）。关闭此窗口即停止。
cd "$(dirname "$0")"
source ~/.zprofile 2>/dev/null; source ~/.zshrc 2>/dev/null; [ -f ~/.cargo/env ] && source ~/.cargo/env
echo "编译中…"
# 一个二进制：rdesk-agent 既是被控端，也能用 server 子命令当服务端
(cd agent && cargo build --release -q) || { echo "编译失败"; read; exit 1; }
mkdir -p logs
echo "启动中…"
./agent/target/release/rdesk-agent server -addr :8080 -agent-token t1 -admin-pass "${RDESK_ADMIN_PASS:-rdesk2026}" -data rdesk-data/domains.json > logs/server.log 2>&1 &
SRV=$!
sleep 1
./agent/target/release/rdesk-agent --server ws://127.0.0.1:8080 --token t1 --name 我的Mac 2>&1 | tee logs/agent.log &
sleep 2; open "http://127.0.0.1:8080/"
trap "kill $SRV; pkill -f 'rdesk-agent --server'" EXIT
wait
