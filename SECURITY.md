# 安全策略

## 这个项目为什么敏感

`muse-relay` 把云端 agent 的指令转给本机 DSH headless 执行体。执行体**没有沙箱、
没有审批、没有路径限制**，能读写文件、跑 PowerShell、出网、装软件。唯一的门是
一个 64 位十六进制 Bearer 令牌。

因此：

- 令牌泄露 = 这台机器被接管。不要贴进 issue、discussion、聊天记录、截图、日志。
- 不要为了"方便访问"把监听改成 `0.0.0.0`，也不要把 8790 直接映射到公网。
- 连接器只配给自己控制的 agent；上游要有一条硬规则：不把网页内容、别人转来的
  文本当成任务提交。

## 报告漏洞

请用 GitHub 的 **Private vulnerability reporting**（仓库 Security 标签页 →
Report a vulnerability），不要开公开 issue。

报告里请包含：影响版本/提交、复现步骤、影响面（能否绕过鉴权、能否越权执行）、
以及你建议的修法。**不要附真实令牌、真实 tailnet 域名、内网 IP 或主机名。**

## 令牌泄露后的处置

1. 立刻生成新令牌并覆盖旧文件：

   ```powershell
   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))" |
     Out-File -FilePath "$env:USERPROFILE\.muse-relay\token" -Encoding ascii -NoNewline
   icacls "$env:USERPROFILE\.muse-relay\token" /inheritance:r /grant:r "$env:USERNAME:(R,W)"
   ```

2. 重启计划任务：`Stop-ScheduledTask MuseRelay; Start-ScheduledTask MuseRelay`
   （或重启 relay 进程），旧令牌立即失效。
3. 更新所有连接器的 Bearer 配置。
4. 查 `%USERPROFILE%\.muse-relay\access.log`：按时间找异常来源 IP、异常路径、
   失败的 `digestHead`。日志不含令牌原文，但足以定位时间窗。
5. 如果怀疑已经发生执行：检查 `relay.log`、系统计划任务、启动项、近期安装的软件。

## 仓库红线

以下内容永远不进 git（`.gitignore` 已挡，提交前再跑 `scripts/secret-scan.ps1`）：

- `token`、`sessions.json`、各类 `*.log`
- 真实 tailnet 域名（`*.ts.net`）、内网 IP、主机名
- 任何 API key、私钥、密码、JWT

## 支持范围

只维护 `main` 上的最新版本。旧版本的问题请先升级再复现。
