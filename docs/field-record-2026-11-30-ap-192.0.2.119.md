# 192.0.2.119（AX1800MI「AP-12」）弱信号接入与剔除 部署记录

时间：2026-11-30 08:45–09:00（Asia/Shanghai）
执行方式：Web 管理接口 `network/sta_kick` 的 `ifname` 参数注入 → root 命令通道 → 文件分块下发 → 重启试装 → 逐接口核验 → 持久启用。全程未使用 SSH（本机 22/23 端口关闭，已实测）。
操作授权：设备所有者本人，会话内确认可完整部署并允许重启。

## 一、设备身份（登录前 `oeminfo` + 登录后 `status/overview?status=1` 双向核对）

| 项 | 值 |
| --- | --- |
| 型号 / 版本 | AX1800MI / **7.1_2022032400**（与现场试点同一已审计版本） |
| 管理地址 | http://192.0.2.119（80，nginx + lua-nginx；22/23/443 关闭） |
| 设备名 | AP-12（`devname`），标题栏备注「心存敬畏,行有所止!」 |
| br-lan MAC | `02:00:00:00:00:0d` |
| 序列号 | `900000002` |
| 内核 / 平台 | 4.4.60 / ipq60xx armv7l，BusyBox 1.30.1，LuaJIT 2.1.0-beta3 |
| overlay 可用 | 17124 KiB（部署后充裕） |
| 云 AC | `http://192.0.2.104:60650/acreport`（本次未做 AC 侧复核，见第六节） |

## 二、前置核验：原厂文件与已审计基线逐字节一致

| 对象 | 本机 SHA-256 | 与现场基线 |
| --- | --- | --- |
| `/rom/lib/modules/4.4.60/umac.ko` | `54171772269e778d3133174dcb6e5d677539e501a1cef2c975ca6a61fbda2319` | **= 已审计原厂模块** |
| 同上 MD5 | `fc2f0ac79447137cc52067be6beb5c0b` | = `build.lua` 的 `expected_old` |
| `/tmp/lua_api/api_network.lua` | `2e63747b5e4b3f3e64e6e8349a5c0fb7a8c2b1aaae1a8c3f68faa370be068770` | = `STOCK_API` |
| `/tmp/www/template/network/wireless_general.html` | `81db685214b8d5f7ef876153e49ffa548759b66407b5edb2cc65b436fd8084d1` | = `STOCK_PAGE` |
| 既有部署痕迹 | 无（`/etc/gecoos/rssi77`、`/lib/wifi/00-rssi77.sh` 均不存在） | prior = CLEAN |

结论：本机固件与现场 AX1800MI 试点为同一构建，补丁链条（`build.lua` → `a1434c78…`）可直接复用，无需重新推导补丁。

## 三、本机与试点的差异（脚本已按此改写）

| 项 | 试点 198.51.101.77 | 本机 192.0.2.119 |
| --- | --- | --- |
| 业务接口 | 6 个 | **4 个**：`ath0`=ssid-1(5G)、`ath01`=ssid-1-5g、`ath1`=ssid-1(2.4G)、`ath11`=ssid-2(2.4G) |
| 排除接口 | ath12 等 | `ath88`（mesh `JIKEAP_MESH_298af5576b34fa5f`，UCI `meshiface='ap'`、`wds='1'`）、`ath99`（SOS 救援 `SOS_52A7`）→ 保持原厂 −90 |
| 序列号 / MAC | 900000001 / `02:00:00:00:00:01` | 900000002 / `02:00:00:00:00:0d` |
| 豁免 MAC | 插座 `02:00:00:00:00:08` + 现场设备 | **无**（按你的选择；补丁体内仍含 `02:00:00:00:00:08` 的驱动级豁免，本机无该设备，属惰性） |
| AC 复核 | AC 198.51.100.3 在线核对 | 未执行（本机由云 AC `192.0.2.104` 管理，现场无该 AC 口令）；改为逐 VAP 读回 + 面板状态复核 |

## 四、部署内容

落盘位置（全部在 overlay 的 `/etc/gecoos/rssi77`，不动固件分区）：

```
/etc/gecoos/rssi77/
  start.sh (3528B)  rssi_kick_ap.lua (11295B)  build.lua (3040B)
  policy.conf = "-75 -82"      owner5119 = 02:00:00:00:00:0d
  umac.ko (2239556B, sha256 a1434c78ca3a2565…f87049)
  api_network.stock.lua  web77/{api_network.lua,rssi77.html,wireless_general.fragment.html}
  wifi-hook.sh (sha256 713696a1ed5a71c8…46c287)
/lib/wifi/00-rssi77.sh          开机钩子（与 HOOK_SHA 一致）
/tmp/www/rssi77.html            面板页
/tmp/lua_api/api_network.lua    面板后端（sha256 13fdcf8c3db4c8c5…8f67e1）
/tmp/www/template/network/wireless_general.html   已追加 <!-- rssi77-policy-panel --> 内嵌框架
```

时间线：08:55:50 导出原厂配置备份 → 上传安装包 10191 B（SHA-256 `9ea7b9f686c09a36…18574c`，分块 base64 落地并校验） → 设备端 `lua build.lua` 用 `/rom` 原件生成补丁模块、SHA-256 命中 `a1434c78…` → `armed=trial` → 08:56:45 重启 → 启动钩子绑定补丁模块 → 健康检查通过 → 08:57:30 `armed=enabled` 持久启用。

## 五、部署后证据

设备端状态行（`/tmp/rssi77-state`）：

```
admit=-75 kick=-82 applied=4 total=4 present=4 readback=-75 tick=1796000333 driver=ready mode=apply policy=enabled
```

| 检查项 | 结果 |
| --- | --- |
| 面板接口 `wireless_generalview?rssi_policy=1` | `{"admit":-75,"kick":-82,"applied":4,"total":4,"status":"running","configured":true}` |
| 逐接口门槛读回 | `ath0/ath01/ath1/ath11 = -75`；`ath88/ath99 = -90`（infra 未被改动） |
| 已加载模块 | `/lib/modules/4.4.60/umac.ko` = `a1434c78ca3a2565…f87049`（md5 `190dca6e45da02b6…41b2a`，2239556 字节），`/proc/mounts` 绑定项在位 |
| 标志文件 | `armed=enabled`，`booting` 已消失，`/tmp/rssi77-bound`、`/tmp/rssi77-healthy`、`/tmp/rssi77-driver-ready` 齐全 |
| 常驻进程 | `start.sh worker`（PID 2451）+ `rssi_kick_ap.lua --loop --apply`（PID 2454）；`start.sh watchdog`（347）为本次启动的 240 s 看门狗，已随 `booting` 消失而失效 |
| 重启计数 | 全程仅一次重启（`boot_id 04eb1119-19cf-4499-a420-020000000013`，两次采样 uptime 105 s→170 s 连续） |
| ARM 本机指令自测 | 78 例全通过：`pump sample=-75 gate=-75: continue`、`one-bit neighbor sample=-76 gate=-75: reject status=34`；未驱动射频 |
| 原厂页面回归 | `/index.html` 200、`/rssi77.html` 200；无标记的 `network/wireless_generalview` 仍返回原厂数据（`ret=1`，SOS 说明等） |
| 配置备份 | `./backups/jike-ap-12/20261130-085550-cdf64c/`（`原配置.cf`、`恢复-192.0.2.119.ps1`、`部署前清点.json`，本地未公开） |

## 六、使用与回退

- **改门槛 / 停用**：登录 `http://192.0.2.119` → 无线网络 → 基本设置 → 底部「弱信号接入与剔除」面板（也可直接访问 `/rssi77.html`）。填 `-75 / -82` 为启用；填 `0 / 0` 保存即停用（准入参数回原厂 −90，剔除停止）。面板要求已登录会话（`sysauth` Cookie）。
- **持久性**：`/etc/gecoos/rssi77/armed=enabled` 使开机钩子每次启动都绑定补丁模块；重启后 `start.sh online` 会重新做健康检查。
- **恢复原厂驱动**：运行备份目录里的 `恢复-192.0.2.119.ps1`（需 AP 管理密码）。它会校验 `/rom` 指纹、删除钩子与启用标志、重启一次，并在 6 分钟内确认新启动 + 原厂模块指纹 + `ath0` 已起。`/etc/gecoos/rssi77` 数据与配置备份保留。
- **只关面板不卸补丁**：面板填 `0 0` 即可，无需重启。

## 七、已知边界（与现场其他 AP 相同）

1. **空口拒接未抓包验证**：`cfg80211tool … g_min_asoc_rssi` 读回 −75 只证明参数已生效，补丁分支的实际拒接由 ARM 指令自测与既有现场记录支持；手机在覆盖边缘被真实拒接的过程仍需独立网卡抓包（与仓库 `docs/verification.md` 口径一致）。
2. **驱动级豁免 MAC 固定为 `02:00:00:00:00:08`**：写死在已审计补丁体中，无法单独更换；本机没有该设备，属惰性项。用户态剔除豁免表已按"本机无豁免设备"渲染，仅含本机自身 br-lan MAC。
3. **未做 AC 侧复核**：本机由云 AC `192.0.2.104:60650` 管理且显示"未在云端绑定"，本次以 AP 侧逐接口读回 + 面板状态作为验收依据；若之后纳入 AC，建议在 AC 侧核对该 AP 在线与配置未被覆盖（AC 下发配置会重建 VAP，导致 `ath` 名称/SSID 变化，届时常驻程序会自动停发到新 VAP 直到 `permitted()` 重新识别）。
4. **管理页仍为 HTTP**：Web 面板沿用原厂 HTTP 会话；`/tmp/www/rssi77.html` 属 web 根目录，任何能访问该 AP 的客户端都能取到页面（数据接口仍需登录）。若在意，可在 RouterOS/AC 侧限制 80 端口可达范围。
5. **重启窗口**：本次重启使AP-12 Wi-Fi（ssid-1 / ssid-1-5g / ssid-2）中断约 65 秒。

## 八、本机脚本（已收录在仓库 `field/ap-192.0.2.119/`）

`field/ap-192.0.2.119/`

| 文件 | 作用 |
| --- | --- |
| `probe.py` / `probe2.py` / `probe3.py` / `probe4.py` | 只读侦察：身份与固件、Web 栈与 UCI、传输层引号行为、部署前置条件 |
| `deploy5119.py` | 部署器（`--check` 只读 / `--apply` 安装+重启+核验），由 `retrofit-ap-198.51.101.67.py` 逐段改写 |
| `audit5119.py` | 部署后只读复核 + ARM 指令自测上传/校验/运行/删除 |
| `status5119.py` | 稳态确认（面板 JSON、标志文件、进程、日志） |
| `final_check.py` | 网页回归（`/index.html`、`/rssi77.html`、原厂/面板两条 `wireless_generalview`） |

运行方式（密码走环境变量，不落盘、不进会话记录）：

```powershell
$env:JK_AP_PASSWORD='<AP 管理密码>'
python -X utf8 '.\192.0.2.119\deploy5119.py' --check   # 只读
python -X utf8 '.\192.0.2.119\audit5119.py'            # 复核
```
