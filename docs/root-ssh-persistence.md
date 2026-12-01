# 第三部分：root 后重启继续保持 root

[项目三大板块](../README.md) · [第一部分：免 root 弱信号剔除](no-root-weak-signal.md) · [第二部分：root 方法（待补充）](root-method.md)

适用于**已经能够以 root 执行命令**、但重启后 SSH 入口或 root 密码恢复的设备。方法是在固件实际保留的配置目录保存服务和认证文件，再通过符号链接接回标准路径。

2026-12-01 在下列设备上完成了现场安装、正常重启和全新 SSH 密码登录验证：

| 项目 | 实测值 |
| --- | --- |
| 型号 / SoC | N3000 / IPQ50XX |
| 固件 | JIKEAP `8.0_2024061700` |
| 内核 / 架构 | Linux `4.4.60` / `armv7l` |
| 服务 | 固件内置 Dropbear `2019.78`，TCP `10022` |
| 可写文件系统 | UBIFS overlay |

这里发布的是已有 root 后的持久化方法。它不负责取得初始 root 权限，不改变无线驱动、弱信号策略、Wi-Fi 密码或 AC 设置。其他型号和固件没有经过这次验证，不能因为都叫“集客 AP”就直接套用。

## 为什么只添加开机脚本仍然会失效

现场最初运行的是：

```text
/tmp/dropbear -> /bin/oem.lua
```

`/tmp` 是内存文件系统，重启后临时链接及其进程消失。还发现另一个问题：这版固件启动后，新增的普通 `/etc/init.d/root-ssh` 文件、普通 `/etc/shadow` 的改动和 `/root` 下备份文件都被移除或恢复，而符号链接及 `/etc/gecoos` 中保存的文件能够保留。

因此，虽然系统挂载了可写 overlay，单独写入 `/etc/init.d` 或修改 `/etc/shadow` 仍不足以持久化。以上是该版本的现场观察，不代表所有固件使用相同的清理规则。

## 最终使用的结构

```text
/etc/gecoos/root-ssh/                  700，仅 root 可访问
├── root-ssh                          procd 服务正文
├── shadow                            600，安装时当前账户认证文件的副本
├── status.sh                         只读检查
├── uninstall.sh                      撤销开机持久化
└── backup/                           安装前备份，包含敏感认证信息

/etc/init.d/root-ssh -> /etc/gecoos/root-ssh/root-ssh
/etc/shadow          -> /etc/gecoos/root-ssh/shadow
/usr/sbin/dropbear   -> /bin/oem.lua
/etc/rc.d/S99root-ssh -> ../init.d/root-ssh
/etc/rc.d/K10root-ssh -> ../init.d/root-ssh
```

`/bin/oem.lua` 是这版固件已有的程序。以 `dropbear` 为调用名时，它提供 SSH 服务；无需下载或分发厂商二进制。

服务交给 procd 管理，使用前台运行模式、独立 PID 文件和原有主机密钥。保留调用文件名 `root-ssh`，避免 `rc.common` 解析符号链接后改变 procd 服务名称。

认证文件从设备本地复制，**不会设置固定密码，也不会每次开机覆盖密码**。脚本不读取外部密码文件，不输出 shadow 内容，不安装额外 SSH 公钥。

## 安装

工具位于 [`tools/root-ssh/`](../tools/root-ssh/)。安装前，先确认当前密码确实能在一条新的 SSH 连接中登录 root，并保留原连接。脚本会拒绝空密码、锁定的 root 条目、未知固件、已存在的安装和冲突路径；它不会代替客户端验证密码能否登录。

### 1. 将工具目录传入 AP 的 `/tmp`

可以使用已有文件传输工具。若设备没有 SFTP，可在电脑的 POSIX shell 中用 SSH 标准输入传输；以下 `AP_ADDRESS` 必须替换为自己的 AP 地址：

```sh
tar -czf root-ssh.tar.gz -C tools root-ssh
ssh -p 10022 root@AP_ADDRESS 'umask 077; cat > /tmp/root-ssh.tar.gz' < root-ssh.tar.gz
ssh -p 10022 root@AP_ADDRESS 'tar -xzf /tmp/root-ssh.tar.gz -C /tmp'
```

若 SSH 明确报出 `no matching host key type`，且服务器只提供 `ssh-rsa`，可仅对这次连接加 `-o HostKeyAlgorithms=+ssh-rsa`。继续核对主机密钥，不需要关闭主机密钥校验。

### 2. 在 AP 的 root shell 中检查并安装

```sh
sh /tmp/root-ssh/install.sh --check
sh /tmp/root-ssh/install.sh
sh /etc/gecoos/root-ssh/status.sh
```

安装当次的 `status.sh` 会显示 `PENDING` 并返回退出码 `2`，表示尚未经过不同启动 ID 的验证；这是待验证状态，不是安装失败。

安装只准备持久化文件和开机入口，**不会杀掉当前 SSH 进程、启动第二个监听器或自动重启**。当前临时 SSH 仍然工作；新服务将在下次开机启动。

服务配置为所有可用地址的 TCP `10022`，允许使用当前 root 密码登录。脚本不会更改防火墙或创建端口转发。

遇到“已存在”或“冲突”提示时先检查已有配置，不能为了继续执行而删除 `/etc/shadow` 或已有服务。现场已手工安装过本方法的设备不需要重复安装公开版；公开版不会接管无法确认归属的安装。

## 必须完成的重启验证

安装结束不等于验证成功。先在电脑保存当前启动 ID：

```sh
ssh -p 10022 root@AP_ADDRESS 'cat /proc/sys/kernel/random/boot_id'
```

在可接受 AP 短暂断网的时候，从现有 root 会话执行：

```sh
sync
reboot
```

等待 AP 启动后，**建立一条全新的 SSH 连接**，仍使用自己的原密码：

```sh
ssh -p 10022 root@AP_ADDRESS
```

在该新连接中检查：

```sh
id
cat /proc/sys/kernel/random/boot_id
sh /etc/gecoos/root-ssh/status.sh
ubus call service list '{"name":"root-ssh"}'
```

需要同时满足：

- `id` 显示 `uid=0(root)`，且确实使用原密码新登录成功。
- 启动 ID 与重启前不同。
- 服务正文、shadow 目标和符号链接保留。
- procd 的 `root-ssh` 实例处于运行状态，监听 `10022`。

只看到 `10022` 开放，可能仍是旧的临时 SSH；只看到文件存在，也不能证明密码认证成功。`status.sh` 负责检查设备状态，无法替代客户端的新登录测试。

## 修改密码之后

本方法保存的是 shadow 文件，修改密码后应核对 `/etc/shadow` 仍指向持久化副本：

```sh
readlink /etc/shadow
```

期望输出 `/etc/gecoos/root-ssh/shadow`。部分密码管理工具可能以原子替换方式将符号链接变回普通文件。出现这种情况时，保留当前会话，先核对当前认证文件与持久化副本，再修复链接并重做新连接及重启验证；不要直接用旧备份覆盖新密码。

## 卸载

在已有 root 会话中运行：

```sh
sh /etc/gecoos/root-ssh/uninstall.sh
```

卸载撤销开机入口，并将**当前**认证内容恢复为普通 `/etc/shadow`，不恢复安装前的旧密码。为保留当前访问，它不会停止当前 SSH 进程；进程和必要的程序链接可以保留至下次重启。单独保留程序链接不会让 SSH 自行开机启动。

保护目录和备份会保留供核查，其中包含密码哈希，应只保存在设备或自己的受保护备份位置，不能上传 GitHub。下一次重启后，临时 SSH 不再自动启动，普通 `/etc/shadow` 也可能再次被原厂启动流程恢复。

脚本只处理本公开版安装标记和仍属于本工具的链接；如果文件已被其他工具替换，会退出并要求先检查，避免删除后来的配置。

卸载中途报错时，保留当前 SSH 会话并先检查文件和启动链接，再决定是否重启。部分步骤可能已经完成，不要把失败退出当成“完全没有改动”，也不要盲目重复执行或删除认证文件。

## 验证范围

| 项目 | 状态 |
| --- | --- |
| 上述持久化布局在指定 N3000 固件上安装 | 现场验证通过 |
| 正常重启后自动启动 SSH、保留密码并新登录 root | 现场验证通过 |
| 原网络、无线配置和 SSH 主机密钥保持 | 现场校验通过 |
| 公开版安装/检查/卸载脚本 | 由现场方案整理；验证记录见下面说明 |
| 公开版重新安装及卸载的真机测试 | 未执行 |
| 冷断电、恢复出厂、固件升级、其他型号 | 未验证 |

现场最初尝试“普通 init 文件”失败，调整为上述布局后通过正常重启验证。公开版增加了固件限制、冲突检查、归属标记和卸载保护，不能把现场方案成功等同于公开脚本在任意设备上通过测试。发布时的脚本验证覆盖 shell 语法和离线模拟场景，具体用例见 [`tests/test_root_ssh.py`](../tests/test_root_ssh.py)。

这项功能与弱信号剔除独立。保持 SSH 登录不会自动开启、关闭或调整弱信号阈值。
