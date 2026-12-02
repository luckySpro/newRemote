#!/bin/zsh
# 本机 Agent 连接云端服务器（需先运行 deploy.command）
cd "$(dirname "$0")"
source ~/.zprofile 2>/dev/null; source ~/.zshrc 2>/dev/null; [ -f ~/.cargo/env ] && source ~/.cargo/env
[ -f logs/cloud-credentials.txt ] || { echo "请先运行 deploy.command"; read; exit 1; }
source logs/cloud-credentials.txt
(cd agent && cargo build --release -q) || { echo "Agent 编译失败"; read; exit 1; }
open "http://$HOST:8080/"
echo "后台：http://$HOST:8080  账号 admin / 密码 $ADMIN_PASS"
./agent/target/release/rdesk-agent --server "ws://$HOST:8080" --token "$AGENT_TOKEN" --name 我的Mac 2>&1 | tee logs/agent-cloud.log
