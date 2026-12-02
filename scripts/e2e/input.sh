#!/bin/bash
# 真实桌面键鼠/剪贴板端到端测试：Xvfb + xterm 作为被控端桌面，浏览器里打字、输入中文、双向剪贴板，
# 再检查 xterm 里执行命令生成的文件。屏幕 2560×720 划成左右两块“显示器”，xterm 在右边一块，
# 先切到第 2 块显示器再操作（同时验证多显示器切换与键鼠坐标偏移）。用法：scripts/e2e/input.sh（先 cd agent && cargo build；需要 Xvfb、xterm）
set -u
R=$(cd "$(dirname "$0")/../.." && pwd); T=$(mktemp -d); P=${PORT:-18081}; D=${XDISPLAY:-:97}
Xvfb $D -screen 0 2560x720x24 > "$T/xvfb.log" 2>&1 & X=$!
sleep 1
# selectToClipboard + 允许 OSC 52 写剪贴板；Ctrl+V 粘贴 CLIPBOARD（xterm 默认没有这个快捷键）
DISPLAY=$D LANG=C.UTF-8 xterm -u8 -geometry 160x45+1280+0 -fa Monospace -fs 11 \
  -xrm 'XTerm*disallowedWindowOps: 20,21,SetXprop' -xrm 'XTerm*selectToClipboard: true' \
  -xrm 'XTerm*VT100.translations: #override Ctrl<Key>v: insert-selection(CLIPBOARD)' \
  -e bash --norc -i > "$T/xterm.log" 2>&1 & XT=$!
"$R/agent/target/debug/rdesk-agent" server -addr :$P -agent-token t -admin-pass pw -turn-port 0 -data "$T/domains.json" > "$T/server.log" 2>&1 & S=$!
sleep 1
DISPLAY=$D RDESK_TEST_DISPLAYS="1280x720+0+0,1280x720+1280+0" RDESK_STATE="$T/agent-state.json" "$R/agent/target/debug/rdesk-agent" run --server ws://127.0.0.1:$P --token t --id xvfb --name 桌面测试 --status-port 47812 > "$T/agent.log" 2>&1 & A=$!
sleep 2
E2E_TMP="$T" E2E_DIR="$R/scripts/e2e" node "$R/scripts/e2e/input.js" http://127.0.0.1:$P; rc=$?
kill $A $S $XT $X 2>/dev/null
[ $rc -ne 0 ] && echo "日志：$T"
exit $rc
