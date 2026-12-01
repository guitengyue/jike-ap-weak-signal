# Web 管理接口的命令注入通道（现场做法）

所属板块：[第一部分：免 root 加入弱信号剔除](no-root-weak-signal.md) · [项目首页](../README.md)。这里记录原有弱信号部署通道；恩山论坛的独立 root 教程预留在[第二部分](root-method.md)。

> **使用范围**　本页与 [`field/`](../field/README.md) 目录记录的是**现场实际使用过**的取得 AP 系统权限的方法。这些设备由设备所有者本人拥有并授权操作。脚本会以 **root** 身份在 AP 上执行命令，并且会重启设备。对任何你没有所有权或书面授权的 AP 运行这些脚本都是不被允许的，也可能违法。

## 一句话说明

集客 AP 原厂 Web 后台的「终端剔除」接口把请求参数 `ifname` 未经引号保护地拼进 shell 命令，已登录的管理员可以在 AP 上以 root 身份执行任意 shell 命令。整套弱信号功能的安装文件都通过这条通道送入 AP，全程没有使用或开启 SSH。

## 缺陷位置

| 项目 | 内容 |
| --- | --- |
| 接口 | `POST /cgi-bin/api/admin/network/sta_kick` |
| 参数 | `ifname`（原厂语义：无线接口名，如 `ath0`） |
| 成因 | 参数值未做白名单校验、未加引号即拼入设备端 shell 命令；该 CGI 以 root 运行 |
| 影响 | 已认证管理员可在 AP 上以 root 执行命令；可读写整机文件系统、更换无线驱动模块、写入开机脚本 |
| 已核对版本 | AX1800MI、AX5RM 的 `7.1_2022032400`；N3000 的 `7.2_2022111500`、`8.0_2024061700` |
| 前置条件 | 知道 AP 网页管理账号口令，且该 AP 的管理端口在网络可达（现场全部为局域网 `http://`，未启用 HTTPS） |

## 利用形态

请求体两个字段都保留原厂参数名，`mac` 填占位地址，`ifname` 在合法接口名之后接一条 shell 片段并用 `#` 注释掉原命令的尾部：

```http
POST /cgi-bin/api/admin/network/sta_kick HTTP/1.1
Host: 192.0.2.119
Cookie: sysauth=<登录后下发的会话 Cookie>
Content-Type: application/x-www-form-urlencoded

mac=02:00:00:00:00:00&ifname=rssi_no_iface%20%3E%2Fdev%2Fnull%202%3E%261%3B%28%20%3C你的命令%3B%20echo%20RSSI_AP_OK%20%29%20%3E%2Ftmp%2Fwww%2Fproof.txt%202%3E%2Fdev%2Fnull%3B%23
```

- `rssi_no_iface` 是一个不存在的命令，用来吃掉原厂逻辑的返回值，保证这一次调用不影响原功能；
- 要执行的命令被包在 `( ... ; echo RSSI_AP_OK ) > /tmp/www/proof.txt` 里，输出落到 nginx 站点根目录，之后用 `GET /proof.txt` 读回，读完立刻 `rm -f` 删除；
- 文件名为 `<前缀>-proof-<32位十六进制>.txt`，每轮随机，避免撞车和被缓存。

**三条实测出来的接口脾气**（写自动化脚本时必须遵守）：

1. **首行换行会被吃掉**。注入内容里的第一个换行在设备端变成一个空格，所以每条命令串都必须以 `\n` 开头，否则第一条命令会和前文粘连。
2. **CGI 会等命令跑完**。客户端在 12 秒超时后断开，设备端仍会把注入的命令执行完毕（用 `sleep 150` 验证：进程完整执行完毕并落盘）。因此长任务（例如在 AP 上给 2.2 MB 驱动模块打补丁，需要数十秒）可以正常完成，脚本侧只要轮询证明文件即可。
3. **输出长度有限**。`iw dev station dump` 这类慢命令会被截断，现场改用 `iwinfo <vap> assoclist` 逐接口快速读取。

## 会话与身份

- **AP 侧登录链**：`GET /cgi-bin/api/admin/oeminfo`（型号）→ `GET /cgi-bin/api/admin/getrandom`（一次性随机数）→ `POST /cgi-bin/api/admin/sysauth`，`username=root`、`password=md5(随机数 + 网页口令)` → `GET /cgi-bin/api/admin/status/overview?status=1` 复核设备自报的型号、固件、管理 IP 与 br-lan MAC。
- **AC 侧登录链**：`POST /api/login` 空体取随机数，再带 `loginid=admin`、`passwd=md5(md5(口令) + 随机数)`；`POST /api/apmgr` 只接受 `apsearch` 与 `stasearch` 两个 action，用于盘点 AP 与无线终端。
- **每条命令前置 GUARD**：脚本写死的命令序列在真正动作前会核对 `br-lan` 的 MAC、`uname -r`、`/rom` 下原厂 `umac.ko` 的 SHA-256、`/sys/devices/soc0/serial_number` 四项，任一不符立刻 `exit 1`。这是为了防止把补丁写到错误的设备上——批量部署时目标清单来自 AC，身份校验来自设备自身，两者交叉核对。

## 现场脚本索引

| 目录 | 内容 |
| --- | --- |
| [`field/web-channel/`](../field/README.md) | 逐台恢复脚本（每个脚本绑定一台 AP）、N3000 恢复器、离线补装器、两台生成器 |
| [`field/pilot/`](../field/README.md) | 2026-11-06 试点的常驻程序、安装脚本、开机钩子、驱动构建与离线自测、网页面板 |
| [`field/drivers/`](../field/README.md) | N3000 与 AX 系列的驱动补丁构建、设备端 ARM 指令自测、离线校验 |
| [`field/fleet-2026-11-30/`](../field/README.md) | AC 集群版：只读盘点、全网部署器、部署后巡检、七个诊断脚本 |
| [`field/ap-192.0.2.119/`](../field/README.md) | 单台 AP 的探测、部署、审计、状态、复核脚本 |
| [`docs/field-record-2026-11-06-fleet.md`](field-record-2026-11-06-fleet.md) | 2026-11-06 全网 9 台 AP / 45 个业务接口部署记录 |
| [`docs/field-record-2026-11-30-fleet.md`](field-record-2026-11-30-fleet.md) | 2026-11-30 集群 7 台 AP 部署记录，含终端前后对比 |

`field/` 下保留的是**现场原始脚本**：路径、型号、序列号、MAC 都写死在脚本里（已按[脱敏对照表](../field/README.md#脱敏对照表)换成占位值）。仓库根目录的 `runtime/` `tools/` `tests/` 是同一套功能的通用化改写版，配置从 `examples/device.example.json` 读取。

## 边界与已知限制

- 该缺陷位于**已认证**的管理接口，不是远程未授权利用；管理面在现场全部为局域网 HTTP，未开启 HTTPS，口令明文在网络上流动，这本身是更大的暴露面。
- 安装过程会重启 AP，单台约 60–70 秒的 Wi-Fi 中断；AC 会向 AP 下发模板并重建 VAP，可能把逐接口参数重置为原厂 `-90`，常驻程序会在自己的周期内重写。
- 空口侧「低信号终端被拒绝关联」的效果**尚未用第三方抓包设备复核**，现有证据是设备端 ARM 指令自测、逐接口 `cfg80211tool <vap> g_min_asoc_rssi` 读回，以及 AC 终端表的前后对比。详见[验证记录与方法](verification.md)。
- 升级或恢复原厂固件会覆盖补丁，需要重新部署；`/etc/gecoos/rssi77` 在 overlay 上，恢复方法见各脚本与[安装指南](install.md#restore)。

## 给厂商的修复建议

1. 在 CGI 入口对 `ifname` 做白名单校验（只允许 `ath<数字>` 且存在于当前 VAP 列表），不要依赖 shell 层的引号。
2. 所有落到 shell 的参数一律用 `printf '%q'` 或改用不经过 shell 的执行方式（`execvp` 传参数组）。
3. 把 Web CGI 从 root 降权到专用用户，特权动作交给一个做参数结构校验的特权助手进程。
4. 管理面默认 HTTPS 并提供强制登录失败锁定；`getrandom`/`sysauth` 的 `md5` 拼接方式建议换成服务端签发的会话令牌。

## 时间线

| 日期 | 事件 |
| --- | --- |
| 2026-11-06 | 首次发现该缺陷并在自有 AP 上验证；同日晚完成 9 台 AP 全网部署，离线补装器为次日补装准备 |
| 2026-11-30 | 在另一套 AC 集群（7 台 AP）重复验证并完成部署，补齐 AC 侧只读盘点与部署后终端对比 |
| 2026-11-30 | 现场脚本与本页方法在公开仓库发布 |

尚未向厂商提交漏洞报告；公开本方法的决定由设备所有者作出。若你复现该缺陷，请遵守当地法律与你的设备授权范围。
