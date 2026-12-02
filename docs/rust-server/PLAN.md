# 服务端改写为 Rust 并与客户端合一 —— 计划

> 2026-12-02 由 Micky 选定方案 C。本文件随进度就地更新。

## 目标

一个 Rust 二进制 `rdesk` 同时具备三种角色：

| 子命令 | 角色 |
|---|---|
| `rdesk run / install / uninstall` | 被控端 Agent（现有功能） |
| `rdesk console` | 打开控制台，远程别人 |
| `rdesk server ...` | 自建服务端：设备中心、管理后台、信令、STUN/TURN、登录、域 |

为路线图第 5 项（客户端兼任超级节点、中继迁入 Rust）打基础。

## 验收链路

1. `rdesk server -agent-token t -admin-pass p` 启动后，原有 Playwright 端到端用例（登录 → 设备列表 → WebRTC 桌面 → `?relay` 中继 → `?jpeg` 兜底 → 远程终端 → 手机触控）全部通过，与 Go 服务端结果一致。
2. 命令行参数、环境变量、HTTP/WS 路径、消息协议、Cookie 格式与 Go 版一致，现有 Agent 与网页无需改动。
3. PR #1 的域功能（`rdesk-data/domains.json`、`d.<域>.xxx` 令牌、角色、域内设备）迁移后数据文件可直接沿用，Go 版 `domain_test.go` 的用例全部翻译为 Rust 测试并通过。
4. 仅服务端的发行包（`--no-default-features --features server`）在无桌面 Linux 上单文件运行，不链接 X11/采集/编码库。

## 架构

- 不拆 workspace，在现有 `agent` crate 内新增 `src/server/` 模块，用 cargo feature 切分：
  - `agent`（默认）：采集、输入、编码、Shell
  - `server`（默认）：HTTP/WS/TURN/登录/域
  - 只开 `server` 时得到瘦服务端；两者都开得到一体化二进制
- 二进制名保持 `rdesk-agent`，额外提供 `rdesk-server` 入口（同一 main，按 argv[0] 或子命令分派），兼容现有部署脚本；正式改名 `rdesk` 放在最后一阶段。
- 依赖（服务端部分）：tokio（已有）、hyper 1 + hyper-util（HTTP）、tokio-tungstenite（已有，WS）、hmac + sha2 + sha1（Cookie、TURN 消息完整性）、include_dir 或 rust-embed（内嵌网页）。TURN/STUN 按 RFC 5389/5766 手写，不引入 TURN 库。
- 网页 `server/web/` 保留原位置，由 Rust 在编译期内嵌；Go 版在功能对齐前继续保留，便于对比测试。

## 分阶段计划

| 阶段 | 内容 | 可检查结果 |
|---|---|---|
| 0 | 计划、决策、进度文档；更新 CLAUDE.md 关键决策 | 本提交 |
| 1 | `server` feature 骨架：参数解析、内嵌网页、登录/登出/Cookie/限速、`/api/devices` | 单元测试 + curl 登录 |
| 2 | Hub：`/ws/agent`、`/ws/view` 转发、帧丢弃策略、`hello`/`stop`/`agent_reconnected` | 本地 Agent（测试图案）+ Playwright JPEG 兜底通过 |
| 3 | STUN/TURN 移植、`/api/ice` 临时凭证、可选 TLS | Playwright WebRTC 直连与 `?relay` 中继通过 |
| 4 | 移植 PR #1 域功能（等 PR #1 合并后以其代码与测试为规格） | 域测试全部通过，数据文件兼容 |
| 5 | CI 改为构建 Rust 服务端（5 平台）、`.command` 脚本切换、云端替换部署 | CI 绿；云端 5G 中继复测 |
| 6 | 删除 Go 服务端，二进制改名 `rdesk`，更新 README/CLAUDE.md | 仓库只剩一个 Rust 产品 |

## 风险

- 已知协议竞态（Go 版同样存在）：查看者快速断开再重连时，旧连接离开触发的 `stop` 可能晚于新连接的 `start` 到达 Agent，导致画面停住。后续给 `stop` 带上查看会话标识或由服务端按会话计数修正。
- 端到端测试：此前 JPEG 兜底“偶发 0 帧”实为测试脚本问题（`waitForFunction` 传入 async 条件会立即通过），已修复。TURN 下“先走 WebRTC 再切 `?jpeg` 收不到帧”与后来的“JPEG 兜底帧 0 帧”同因：状态面板每秒把 `frames` 清零，调试构建 JPEG 只有约 3fps，计数永远到不了 5；实际画面正常。已改用累计计数 `jpegFrames`，并新增“中继后切 JPEG”用例（2026-12-02）。
- 瘦服务端（只开 `server` feature）需要把 main.rs 中 Agent 部分放到 `agent` feature 之后，改动较大，等修 Windows 编译的线程合并后在阶段 5 做。

- 一体化二进制默认包含采集/编码依赖，服务器部署应使用瘦服务端产物（阶段 5 在 CI 里分别出包）。
- 自研 TURN 移植后需在复杂 NAT/Safari/Firefox 下复测（Go 版本来就未验证）。
- 修 Windows 编译的线程会改 `agent/Cargo.toml` 与 CI；本计划对 Cargo.toml 只追加 feature 与依赖，合并时手工解决。
- PR #1 合并前 Go 服务端仍在变化：阶段 1–3 不涉及域，阶段 4 再统一移植。

## 待拍板

- 最终产品名与二进制名（建议 `rdesk`）。
- 是否在阶段 6 之后再做 Tauri 桌面外壳（方案 A 的界面部分仍可叠加在本方案之上）。

## PR #1 域功能的兼容约定（来自域注册线程，2026-12-02）

1. `domains.json`：`{"version":1,"domains":{id:{id,name,enroll_secret,created,users:{name:{username,role,salt,hash,created}},invites:[{id,code_hash,role,expires,remaining,created_by,created}]}}}`
2. 密码哈希：PBKDF2-HMAC-SHA256，210000 次，32 字节；salt 为 base64url 字符串、按原始字节使用；hash 为无填充标准 base64。
3. 邀请码：`code_hash` = sha256(去首尾空格的明文) 的 hex。
4. 设备令牌：`d.<id>.<enroll_secret>`，常量时间比较。
5. 会话 Cookie：base64url(`domain|user|exp`) + `.` + HMAC-SHA256；重启即失效，无需跨实现兼容。
6. Hub 键为 `domain/id`；`/ws/view?id&domain` 中域成员的 domain 由服务端强制为会话所属域。
