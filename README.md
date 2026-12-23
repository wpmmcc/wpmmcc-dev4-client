# wpmmcc-client · 客户端

`apps/desktop` 是 Tauri 桌面，`crates/app-cli` 和 `crates/app-mcp` 提供命令行与外部 Agent 入口。三者经 Owner 访问本地运行时。个人空间免费免登录；频道空间按实例和成员隔离。这里不运行官网或频道后台。

`crates/protocol` 是共享消息的源头。参见 [兼容规范](docs/compatibility.md)。`pnpm dev` 仅启动前端，`pnpm tauri:dev` 启动桌面开发模式。

## 独立验证

在本仓根目录使用 Rust stable（至少 1.95）、Python 3.12、Node.js 22 和 pnpm 12。Ubuntu 24.04 需安装 `pkg-config libdbus-1-dev zstd libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf`。以下为 [CI](.github/workflows/ci.yml) 检查，不包含部署或跨服务联调。

```sh
pnpm install --frozen-lockfile
pnpm test
pnpm build
cargo check --workspace --locked
cargo test --locked -p wpmmcc-protocol --lib
```

桌面 CI 在本仓运行完整的前端测试，官网组件由官网仓独立验证。共享 crate 和注册表在这里修改；源提交通过验证后，官网和频道仓各自用 `scripts/shared_crates.py sync --from` 指向该检出并核对副本。

## 身份边界

官网账号可申请加入，也可绑定已有频道成员。绑定要求官网邮箱已验证、本人核对邮箱并在频道侧再次输入频道密码；双方交换签名挑战和证明，不共享密码或会话。只有申请获批或绑定成功后才能签发一次性签名 SSO 票据（最长 5 分钟）。频道核对受信公钥、目标频道和实例、时效、重放及本地成员状态，再签发本地会话。官网 Bearer 不是频道凭证；购买者不自动成为成员或管理员。价格仅展示，不开通真实支付。

签名消息、字段和顺序见 [频道协议](crates/protocol/CHANNEL_CONTRACT.md)。开发约束见 [AGENTS.md](AGENTS.md)。

## 本地跨端验收（可选）

分别在官网仓、频道仓执行 `cargo build --locked -p wpmmcc-cloud-api`、`cargo build --locked -p wpmmcc-channel-server`，也可使用已经构建的可信开发版二进制文件。回到本仓执行：

```sh
python3 scripts/channel_smoke.py --portal /path/to/wpmmcc-cloud-api --channel /path/to/wpmmcc-channel-server
```

脚本只在回环地址启动临时实例，使用沙箱订单、临时邮箱验证和独立加密文件保险库，不接入已有数据库和系统钥匙串。它通过实际 CommandBus 验证目录、申请、审批、进入、设备注册、撤权后拒绝签发、密码绑定和官网解绑，并检查旧接口和票据重放。测试不替代 Tauri 原生窗口、生产网络和实付验收。
