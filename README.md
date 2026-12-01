# 集客 AP：免 root 弱信号剔除、root 与重启保持

项目分为三个板块，按自己的需求选择入口：

| 板块 | 要解决的问题 | 入口与状态 |
| --- | --- | --- |
| **1. 免 root 加入弱信号剔除** | 不事先开启 root SSH，在原厂固件上增加弱信号拒接和剔除 | [使用说明与原有安装流程](docs/no-root-weak-signal.md)，已提供 |
| **2. root 的方法** | 获取可登录使用的 root 入口 | [root 方法与现场验证](docs/root-method.md)，已提供 |
| **3. root 后重启继续保持 root** | 已有 root，解决重启后 SSH 或密码失效 | [持久化说明与工具](docs/root-ssh-persistence.md)，已提供 |

## 1. 免 root 加入弱信号剔除

这是项目原来的功能：手机连接时，信号低于 **−75 dBm** 就拒绝接入；已经连接后，连续三次新的有效读数低于 **−82 dBm** 才剔除。两个阈值可在 AP 的设置页调整。

这里的“免 root”指**无需事先开启 root SSH，也无需先完成第二板块的 root 操作**。原有部署通过已登录的 Web 管理通道执行系统命令，功能在 AP 内仍以系统权限运行。

- [板块总览、支持固件与使用说明](docs/no-root-weak-signal.md)
- [原厂 AP 的实际部署经过](docs/getting-started.md) · [Web 部署通道与现场脚本](docs/web-command-channel.md)
- [通用版安装、配置、验证与恢复](docs/install.md) · [弱信号脚本与配置清单](docs/source-map.md)
- [后台已有功能面板：修改门槛或关闭](docs/getting-started.md#panel)

原有功能源码、现场脚本和安装路径继续保留在 `runtime/`、`field/`、`tools/` 等目录。

## 2. root 的方法

来自**恩山无线论坛**的方法：把 AP 上报的 AC 地址改成自己手上，让设备主动连上来，由"AC"下发命令，设备侧以 root 执行。不需要已知的控制台口令，不需要 root，不需要真实 AC 设备，也**不重启** AP。

- [方法、原理、适用固件、恢复方法与验证记录](docs/root-method.md)（页首标注恩山原帖链接与出处）
- [2026-12-01 逐台执行记录](docs/field-record-2026-12-01-root-stage2.md)
- [接口客户端](tools/microac/microac_root.py) · [自建 AC 回包脚本](tools/microac/acd_god.py) · [离线测试](tests/test_microac.py)

现场验证范围为 AX1800MI / AX5RM `7.1_2022032400`、N3000 `7.2_2022111500` 与 `8.0_2024061700`。脚本只用标准库，不内置口令；`probe` 与 dry-run 不改配置，写操作需显式 `--yes` / `--apply`。取得 root 后要跨重启保留，见第三板块。

## 3. root 后重启继续保持 root

适用于**已经能以 root 执行命令**的 AP：将 SSH 服务和认证文件保存到实测可保留的配置目录，再通过符号链接接回系统路径，使重启后仍可登录。

- [原理、安装、重启验证和卸载](docs/root-ssh-persistence.md)
- [安装、检查与卸载脚本](tools/root-ssh/)
- [离线测试](tests/test_root_ssh.py)

目前现场验证范围为 **N3000 / JIKEAP `8.0_2024061700` / Linux `4.4.60`**。公开脚本保留设备当前密码，不内置密码；适用范围和真机、离线验证的区别见详细说明。

只需要弱信号剔除，可以直接从第一板块开始。已有 root、只想解决重启失效，可以直接进入第三板块。

