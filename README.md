# 潮汐 VPN 控制台

## 项目结构

| 目录 | 用途 |
|---|---|
| `src/` | Ubuntu 服务端、统计与服务控制 |
| `scripts/` | 安装与卸载脚本 |
| `static/` | 面板 HTML、样式与 JavaScript |
| `windows/` | Windows 启动器和 SSH 转发工具 |
| `tests/` | 后端测试与 Edge 页面测试 |

根目录保留 `deploy.py`、`.env`、`.env.example`、项目说明和 Git 规则。

## 日常入口

**应急 SSH**　双击 `windows/Open-SSH.cmd` 直接连接 `.env` 的 `SERVER_IP`。只需要有效的服务器地址、已有的 OpenSSH 密钥和可信主机记录，不依赖管理网页、面板密码或 VPN 进程。启动器禁用 SSH 跳板、代理命令和共享连接，连接超时为 25 秒，配置 2 次连接尝试。系统路由或网络中断仍会影响直连。

**Clash**　新安装及面板下载的 `clash.yaml` 在规则模式下先直连服务器 IPv4 和本地回环地址，其余再走代理。TUN 配置增加服务器 `/32` 排除项，未主动开启 TUN。使用客户端合并配置时请检查最终生效的规则和路由排除项。全局模式或其他订阅可能覆盖这些设置。旧版节点重新下载时只升级导出副本，已经导入 Windows 的旧配置不会自动更新。

**管理网页**　Windows 双击 `windows/Open-Panel.cmd`。它读取当前目录 `.env`，通过已有的 OpenSSH 主机配置建立回环转发，等页面可用后打开浏览器。登录使用 `PANEL_PASSWORD` 的值。保留终端窗口即可继续访问。关浏览器或关本地隧道不改变云端状态。默认管理地址为 `http://127.0.0.1:18761/`。不需要在云端放行管理端口。

| 操作 | 实际效果 |
|---|---|
| 页面暂停 | 写入持久暂停标记，然后停止 `my-vpn.service`。保留所有节点密钥。 |
| 页面继续 | 移除暂停标记并启动原服务。建立新连接时仍用原有客户端配置。 |
| 页面停止 / 启动 | 停止会写入独立标记并保留密钥。启动可清除停止标记。暂停后请点继续。 |
| 页面重启 VPN | 只重启运行中的 VPN，会短暂断开客户端。 |
| 单独启停或重启面板 | 只改变面板，VPN 由自己的 systemd 单元管理。面板异常退出后 5 秒尝试重启。 |
| 停止整个项目 | 在 Ubuntu 项目根目录执行 `python3 -B deploy.py stop`，同时停面板和 VPN，跨重启保留，不卸载。 |
| 启动整个项目 | 执行 `python3 -B deploy.py start`，恢复面板和未单独暂停或停止的 VPN。未安装时只启面板。 |
| 手动卸载 | 先暂停或停止，再核对清单、密码和确认文字。不会自动卸载。 |
| 安装 | 仅未安装时允许。调用项目内脚本下载已固定校验值的 Xray 并生成全新密钥。在服务管理页重新输入面板密码下载 `clash.yaml`，旧配置会失效。 |

## 位置与配置

- `src/panel.py` 只监听本机，登录有效期 8 小时。固定 API 只接受预设动作。`static/` 存放无需构建的界面。
- `src/service.py` 管理运行清单、受控脚本和备份。`scripts/` 两个脚本源自用户提供的 `vpn/2`。`install.sh` 将原先硬编码的 IP 改为从进程环境读取，面板只传入 `SERVER_IP` 和系统路径。`uninstall.sh` 与原件逐字节一致。更改脚本后须重新审核并同步 `src/service.py` 内的校验值。
- `deploy.py` 将当前绝对路径写进独立的 `vpn-panel.service`，仅给 `my-vpn.service` 添加 `90-vpn-panel.conf`，不改原单元文件。服务启动后需保持此目录可用。系统启动时面板随系统启动，手动暂停跨重启保留。
- `.env` 只保存 `SERVER_IP`、`PANEL_PORT` 和高强度随机 `PANEL_PASSWORD`。不要把真实文件提交或发给他人。示例 `.env.example` 需更换地址与密码。Linux 上 `.env` 由 root 持有，权限 600。面板以 root 运行，适用于个人可信服务器，不能对外转发或公开到公网。
- `/root/my-vpn` 由原安装器管理，保留运行文件、密钥和客户端配置。`/var/lib/vpn-panel` 独立保存 SQLite、暂停标记、服务设置备份和日志切换前的配置备份。同步或迁移代码不会复制这些敏感数据。卸载 VPN 不清除历史数据和含旧密钥的备份。

## 统计边界

`src/monitor.py` 每 2 秒从 `ss` 提取 Xray 主进程的 443 入站 TCP 计数。按来源 IP 和北京时间分日，保留约 90 天。采集启动时以已存在连接的计数为基线。连接详情里的原始计数覆盖该连接整个生命周期。短连接、两次采样间的尾部流量和面板离线期间的数据可能漏计。上传和下载按客户端视角显示。IP 包括未完成代理认证的 TCP 来源，多个设备可共用公网 IP。这些数值不能用于计费。图中没有记录的日期以 0 显示。

访问记录默认沿用已有服务的关闭设置。用户明确启用后，面板先在受限目录备份配置，校验 Xray 配置并在必要时重启代理。只对获授权的客户端开启。系统日志里的 accepted 事件提供来源、目标域名或 IP、端口和协议。面板保留约 7 天，每日清理过期明细。系统日志的保留期由 journald 独立管理。原服务的日志限速可能丢失事件。无法补录未开启时的访问，也不读取网页正文、HTTPS 路径或查询参数。

## 部署、迁移和恢复

首次从 Windows 自动安装面板可执行 `python -B -X utf8 -u windows/launcher.py deploy`。只在服务器 `/root/vpn-panel` 不存在时上传允许列表中的文件。已有部署直接双击入口。SSH 主机密钥必须已在本机确认。不要在不可信机器上复制真实 `.env`。

手工部署或移动项目时，选 root 控制且其他用户不能写入的永久目录，避开代理运行目录和私有临时目录。带上隐藏的 `.env`。在新目录运行 `python3 -B deploy.py check`，再执行 `python3 -B deploy.py apply`。升级时先解除旧的强依赖再重启面板，检查运行中的 VPN 主进程号是否变化。首次接入已有运行节点无需重装。两份脚本依赖 Linux ARM64、root、Python 3.10+、systemd、iproute2、util-linux 和 Bash。同一台机器仅管理一份 `my-vpn.service`。

只操作云端面板时分别使用 `systemctl stop vpn-panel.service` 和 `systemctl start vpn-panel.service`。之前若执行过整项目停止，请用 `python3 -B deploy.py start` 恢复。需要撤回面板接管时，执行 `python3 -B deploy.py rollback <首次部署输出的 BACKUP 绝对路径>`，恢复原服务配置和当时的运行状态。主动回滚旧绑定可能中断代理，需配套恢复对应版本代码。回滚不会删除项目，也不会恢复已被手动卸载的 VPN。控制台不可用时使用云端 SSH 终端操作。

## 验证入口

`python -B -X utf8 -u tests/test_panel.py` 在内存里检查权限边界、统计、脚本校验、暂停恢复和卸载保护。`python -B -X utf8 -u tests/browser.py` 需要 Playwright 和 Edge，用保留网段演示数据测试 UI，两组测试均不操作生产服务。部署的实际结果以现场 `systemctl`、监听地址和面板 API 回读为准。
