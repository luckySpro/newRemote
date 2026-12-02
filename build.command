#!/bin/zsh
# 编译服务端与 Agent，日志写入 logs/build.log
cd "$(dirname "$0")"
source ~/.zprofile 2>/dev/null; source ~/.zshrc 2>/dev/null; [ -f ~/.cargo/env ] && source ~/.cargo/env
exec > >(tee logs/build.log) 2>&1
echo "== $(date) =="; sw_vers; uname -m; go version; cargo --version
echo "== server =="; (cd server && go build -o rdesk-server . && ls -la rdesk-server) || echo "SERVER BUILD FAILED"
echo "== agent ==";  (cd agent && cargo build --release && ls -la target/release/rdesk-agent) || echo "AGENT BUILD FAILED"
echo "== done =="
