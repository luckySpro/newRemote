#!/bin/zsh
# 编译一体化客户端（Agent + 内置服务端）与瘦服务端，日志写入 logs/build.log
cd "$(dirname "$0")"
source ~/.zprofile 2>/dev/null; source ~/.zshrc 2>/dev/null; [ -f ~/.cargo/env ] && source ~/.cargo/env
mkdir -p logs; exec > >(tee logs/build.log) 2>&1
echo "== $(date) =="; sw_vers; uname -m; cargo --version
echo "== agent + server（一体化） =="; (cd agent && cargo build --release && ls -la target/release/rdesk-agent) || echo "AGENT BUILD FAILED"
echo "== server（瘦构建） =="; (cd agent && cargo build --release --no-default-features --features server --target-dir target/server && ls -la target/server/release/rdesk-agent) || echo "SERVER BUILD FAILED"
echo "== done =="
