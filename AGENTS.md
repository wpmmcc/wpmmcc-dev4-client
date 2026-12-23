# wpmmcc-client 协作规则

不内置模型。桌面、CLI、MCP 统一经 Owner 单写；不可用时拒绝操作，不直写数据库。MCP 绑定单项目，只开放 L0–L2。保护离线导出和未同步数据，撤权先锁定，不能误删个人或其他频道资产。

改协议时同步 `crates/protocol`、契约说明和测试；涉及桌面类型运行 `pnpm export:bindings`，核对生成差异和中英文文案。共享变更只在这里改，提交后通知消费仓同步 vendor 和注册表。

界面称“频道”，保留 `organization_id`、`org_instance_id` 等既有线协议字段和签名语义。官网账号可申请加入，也可绑定已有频道成员。绑定要求官网邮箱已验证、本人核对邮箱并在频道侧再次输入频道密码；双方交换签名挑战和证明，不共享密码或会话。只有申请获批或绑定成功后才能签发一次性签名 SSO 票据（最长 5 分钟）。频道核对受信公钥、目标频道和实例、时效、重放及本地成员状态，再签发本地会话。官网 Bearer 不是频道凭证；购买者不自动成为成员或管理员。价格仅展示，不开通真实支付。

## 验收

在本仓根目录按 [README](README.md) 准备依赖并运行：

```sh
pnpm install --frozen-lockfile
pnpm test
pnpm build
cargo check --workspace --locked
cargo test --locked -p wpmmcc-protocol --lib
```

检查个人离线使用、频道切换隔离、撤权拒绝及 Owner 不可用时无写入。 报告实际结果、未验证项及回退方式。不读写 `.env`，日志先脱敏；未经授权不推送、部署或接触生产数据。
