# 进度（只追加）

| 时间 (UTC) | 阶段 | 完成 | 下一步 |
|---|---|---|---|
| 2026-12-02 04:20 | 0 | 计划、决策、进度文档；CLAUDE.md 决策更新 | 阶段 1：server feature 骨架与登录 |
| 2026-12-02 04:20 | 1–2 | `agent/src/server/`：参数（兼容 Go flag）、内嵌网页、登录/Cookie/限速、设备列表、Agent/查看端转发；6 个单元测试；`scripts/e2e/run.sh` 对 Go 与 Rust 服务端各 10 项全部通过 | 阶段 3：STUN/TURN 移植与 /api/ice |
| 2026-12-02 04:30 | 3 | STUN/TURN 移植（`turn.rs`）、`/api/ice` 临时凭证、`-tls-cert/-tls-key` HTTPS（rustls+ring）；10 个单元测试；e2e：RELAY=1 下 Go/Rust 均走通 relay 候选画面，TLS=1 登录与 Secure Cookie 通过 | 阶段 4：等 PR #1 合并后移植域功能；期间可先做阶段 5 的 CI 准备 |
| 2026-12-02 04:45 | 4 | 域功能移植：`domain.rs`（存储、PBKDF2、邀请、角色、注册令牌）、`domain_api.rs`（全部 /api 域接口）、会话载荷 域\|用户\|过期、Hub 按 域/ID 隔离、删除域断开设备；`-data`、`-allow-register`，`-agent-token` 可空；Go 版 domain_test.go 全部用例移植为 Rust 测试（共 21 个通过）；Go↔Rust 数据文件双向互通实测；e2e 新增网页注册域/域设备接入/域隔离/邀请加入，Go 与 Rust 均 16/16 | 阶段 5：等 PR #2 合并后改 CI、瘦服务端 feature、部署脚本 |
| 2026-12-02 05:00 | 5 | feature 切分：`agent`（采集/编码/键鼠/Shell）与 `server`，默认都开；main.rs 只做分派，Agent 逻辑移到 agent.rs；瘦服务端（只开 server）不含任何 Agent 依赖，e2e 16/16；CI 新增 Rust 瘦服务端 5 平台（产物 rdesk-server-*，含测试），Go 版改名 rdesk-server-go-*；run/build/deploy 脚本切到 Rust；deploy 的 systemd 增加 StateDirectory 持久化域数据；CLAUDE.md 更新 | 阶段 6：确认云端用 Rust 服务端运行正常后删除 Go 版、改名 rdesk |
