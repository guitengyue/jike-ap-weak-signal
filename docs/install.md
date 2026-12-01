# 安装、配置、验证与恢复

所属板块：[第一部分：免 root 加入弱信号剔除](no-root-weak-signal.md)。本页安装的是弱信号功能；已有 root 后的 SSH 持久化请看[第三部分](root-ssh-persistence.md)。

本页把常驻程序、网页面板和驱动补丁装到**一台指定的 AP**。完成后，可以在这台 AP 的原生无线设置页调整接入与剔除门槛，重启后继续使用。

**版本说明。** [实装记录](getting-started.md)记载的是现场定制版。本页使用新整理的配置生成器和安装包，已做离线验证，尚未用这套整合流程在真机重新安装。设备端的 ARM 指令测试也有明确边界，真实无线拒接的验收见[验证方法](verification.md)。

流程为 **备份 → 采集 → 配置 → 构建 → 暂存 → 重启试装 → 核验确认 → 页面设置 → 再次重启**。每一节标明在电脑、AP 或浏览器中操作。先完整做完一台，再处理下一台。

## 1. 选定 AP，备份并准备操作入口

在 AC 中找到目标 AP，记下它自己的管理地址、型号和完整固件构建号，再登录 **AP 自己的原厂管理页**。从配置备份页面导出原配置文件，留在电脑上。不要将仓库 ZIP、后面生成的安装包或 `.ko` 文件上传到“固件升级”。

本流程支持以下构建，还会逐项校验原厂驱动、API 和页面的 SHA-256。型号相同但构建号不同，也不能直接套用。

| 型号 | 完整固件构建号 |
| --- | --- |
| AX1800MI、AX5RM | `7.1_2022032400` |
| N3000 | `7.2_2022111500` |
| N3000 | `8.0_2024061700` |

继续前应具备以下条件。

- 设备管理员已提供 **root 系统命令入口和双向文件传输通道**。能够在 AP 上运行命令、上传脚本，也能取回文件。
- 管理电脑在这台 AP 重启时仍能通过有线网络或控制台管理它。后面需要在启动看门狗到期前重新连接并确认。
- AP 当前运行原厂驱动，没有本项目的旧安装、试装目录或启动钩子。已有安装应先按它原来的恢复方法处理。
- 电脑有 Python 3，工作目录位于支持硬链接的本地磁盘，例如 NTFS；AP 的 `/overlay` 至少还有 8192 KiB 可用空间。

现场原厂设备没有使用或开启 SSH。**网页管理员账号本身不等于系统命令入口**；现场用于取得该入口的 Web 缺陷触发方法、请求形态与逐台脚本已收录在 [Web 命令注入通道](web-command-channel.md) 和 [`field/` 目录](../field/README.md)。本文按“已有命令入口”的通用流程书写，下文的“AP · shell”均在你已经具备的授权控制台中执行，文件传输使用你已有的工具。若只有原厂网页账号，可参考上面两篇文档在**自己拥有**的设备上建立入口，或先由设备管理员提供这两项条件。

## 2. 在电脑建立这台 AP 的工作目录

从仓库页面选择 **Code → Download ZIP** 并解压，在有 `README.md`、`tools`、`runtime` 的目录打开 PowerShell。已使用 Git 的读者也可以克隆仓库。

**电脑 · PowerShell**

```powershell
Get-Item .\runtime\inspect.lua
$Work = Join-Path (Get-Location) 'private\ap-01'
if (Test-Path $Work) { throw '此工作目录已存在，请为这次安装换一个名字' }
New-Item -ItemType Directory -Path $Work | Out-Null
Copy-Item .\examples\device.example.json (Join-Path $Work 'target.json')
py -3 -m venv .venv
& .\.venv\Scripts\python.exe -m pip install keystone-engine==0.9.2
```

若 Windows 只有 `python` 命令，用 `python -m venv .venv` 代替对应一行。后续电脑命令都在此 PowerShell 窗口和仓库根目录运行；新开窗口时，需要重新切回目录并设置 `$Work`。

将刚导出的原配置保存为 `$Work` 目录里的 `factory.cf`。每台 AP 使用自己的目录，例如下一台用 `private\ap-02`。目录中的配置、清单和安装包含设备地址、MAC 与 SSID，属于你的私有产物；不要加入公开提交。

## 3. 采集 AP 信息，取回原厂模块

先通过已有传输通道，将电脑上的 `runtime/inspect.lua` 原样上传到 AP 的 `/tmp/rssi77-inspect.lua`。

**AP · shell**　确认权限和 Lua 环境。前两项应分别输出 `0`、`4.4.60`，最后一项应输出 `Runtime dependencies OK`。

```sh
id -u
uname -r
df -k /overlay
lua -e 'assert(jit and jit.arch=="arm"); require("ffi"); require("bit"); require("cjson.safe"); require("nixio.fs"); assert(require("uci").cursor); assert(require("iwinfo").qcawifi.assoclist); print("Runtime dependencies OK")'
```

**AP · shell**　执行只读采集，并把标准输出保存成 JSON 文件。文件应是一条完整 JSON 对象，不包含命令提示符或 Lua 错误信息。

```sh
umask 077
lua /tmp/rssi77-inspect.lua > /tmp/rssi77-inventory.json
cat /tmp/rssi77-inventory.json
sha256sum /rom/lib/modules/4.4.60/umac.ko
```

采集脚本读取原厂模块、管理页摘要和候选业务接口，不修改无线配置。输出应含 `kernel`、`management_mac`、`stock_sha256`、`live_sha256`、`business` 和 `existing_installation` 等字段。最后一项应为 `false`；`business` 应列出这台 AP 实际广播给终端使用的接口和 SSID。

现在用已有传输通道取回两个文件。

| AP 上的来源 | 电脑 `$Work` 中的目标 |
| --- | --- |
| `/tmp/rssi77-inventory.json` | `inventory.json` |
| `/rom/lib/modules/4.4.60/umac.ko` | `stock.ko` |

`stock.ko` 必须来自这台 AP 的 **`/rom` 只读原件**。用文件传输取回二进制文件，不要把终端里的文本输出保存成 `.ko`。

**电脑 · PowerShell**　解析清单，核对传输后的模块摘要。

```powershell
$Facts = Get-Content (Join-Path $Work 'inventory.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$StockHash = (Get-FileHash (Join-Path $Work 'stock.ko') -Algorithm SHA256).Hash.ToLowerInvariant()
if ($StockHash -ne $Facts.stock_sha256) { throw '取回的模块与 AP 原件摘要不一致' }
$Facts | Format-List kernel, management_mac, serial, stock_sha256, live_sha256, existing_installation
$Facts.business | Format-List
```

如果采集报错、JSON 无法解析、模块摘要不一致，或 `existing_installation` 为 `true`，先在这里停下并查明原因。后面生成配置时还会校验精确固件摘要。

<details>
<summary>仅当设备已经提供 SSH/SCP 时，传输命令可以这样写</summary>

这些命令用于替代本节的文件传输步骤，不会为原厂固件开启 SSH。先在电脑设置地址，首次连接核对主机指纹。

```powershell
$Ap = Read-Host '已提供 SSH 的目标 AP 管理地址'
scp .\runtime\inspect.lua "root@${Ap}:/tmp/rssi77-inspect.lua"
ssh "root@$Ap"
```

在 AP shell 执行本节采集命令后，输入 `exit` 回到电脑，再取回文件。

```powershell
scp "root@${Ap}:/tmp/rssi77-inventory.json" (Join-Path $Work 'inventory.json')
scp "root@${Ap}:/rom/lib/modules/4.4.60/umac.ko" (Join-Path $Work 'stock.ko')
```

只有设备确实提供旧式 SCP 时，才将电脑端的 `scp` 改为 `scp -O`。使用其他控制台或文件传输通道时，保持相同文件内容和目标路径即可。

</details>

## 4. 填写单机配置，审核接口和豁免

**电脑 · 编辑器**　打开 `$Work/target.json`，按这台 AP 的实际信息修改。示例中的 `192.0.2.10` 是文档保留地址，程序会拒绝它，必须替换。

- `host` 填 AP 自己的内网 IPv4 地址，允许 `10.*`、`172.16.*` 至 `172.31.*`、`192.168.*`。它用于登记目标，配置生成器和构建器不会连接这个地址。
- `model`、`version` 必须与第 1 节的型号和完整构建号完全一致。
- `management_mac` 填刚采集的 `management_mac`，即 AP 的 `br-lan` MAC。不要填终端 MAC 或某个无线 BSSID。
- `serial` 保持空字符串，`business` 保持 `{}`，下一步由采集结果填写。
- `admit`、`kick` 默认分别为 `-75`、`-82`。两者都填 `0` 表示初始关闭。启用时，`admit` 范围为 `-89` 至 `-31`，`kick` 为 `-110` 至 `-40`，且 `kick < admit`。
- `exempt_mac` 默认 `null`。如果需要保护一个固定终端，填它实际使用的 Wi-Fi MAC。此地址同时跳过新增的接入门槛和弱信号剔除，Wi-Fi 认证仍有效。当前整套安装包支持一个此类例外。

不要增加密码字段。保存为 UTF-8 JSON，字符串用双引号，最后一个字段后面不加逗号。

**电脑 · PowerShell**　生成 `profile.json`。输出文件必须尚不存在。

```powershell
& .\.venv\Scripts\python.exe .\tools\make_profile.py `
  (Join-Path $Work 'target.json') `
  (Join-Path $Work 'inventory.json') `
  (Join-Path $Work 'profile.json')
```

成功输出为：

```text
Profile created. Review each business interface/SSID and the optional exception before building.
```

**电脑 · 编辑器**　打开生成的 `profile.json`，逐项检查 `business`。它是“接口名 → SSID”的映射；双频同名 Wi-Fi 可能有多个接口。只保留你准备启用策略的业务接口，可以删除不需要的项，至少留一项。不要凭猜测增加接口，也不要纳入 Mesh、上联、无线回程或 SOS 救援网络。需要核实时，在 AP 上运行 `iw dev` 和 `ls /sys/class/net/br-lan/brif`，对照实际类型、频率和 SSID。

最后复查 `management_mac`、阈值和 `exempt_mac`。**真正用于构建的是 `profile.json`**；生成后再修改 `target.json` 不会自动更新它。豁免编入驱动，后续不能仅靠网页临时添加或改成另一个 MAC。

## 5. 在电脑构建这台 AP 的安装包

**电脑 · PowerShell**　`bundle` 是本次的新输出目录，不能预先存在。

```powershell
& .\.venv\Scripts\python.exe .\tools\build_bundle.py `
  (Join-Path $Work 'profile.json') `
  (Join-Path $Work 'stock.ko') `
  (Join-Path $Work 'bundle')
```

成功后应有 `bundle/bundle.tar.gz` 和 `bundle/manifest.json`。终端会输出 `Created bundle.tar.gz and manifest.json` 和归档成员数，并提示 `Keep generated bundles private; they contain the reviewed AP identity and SSIDs.`。成员数随仓库版本变化。

安装包包含本机重建脚本、ARM 测试、设备配置、启动和恢复脚本、常驻程序与网页文件。原厂 `stock.ko` 不放进包，AP 会从自己的 `/rom` 重建补丁。

**电脑 · PowerShell**　保存待传文件的摘要，并查看清单。

```powershell
$Archive = Join-Path $Work 'bundle\bundle.tar.gz'
(Get-FileHash $Archive -Algorithm SHA256).Hash.ToLowerInvariant()
Get-Content (Join-Path $Work 'bundle\manifest.json') -Raw
```

接下来只把这份 `bundle.tar.gz` 传给配置对应的 AP，目标路径为 `/tmp/rssi77-bundle.tar.gz`。不要把一台 AP 的包用于另一台。

## 6. 在 AP 检查并暂存

**AP · shell**　先计算上传文件的摘要，与电脑输出逐字比较。相同后才能解包。

```sh
sha256sum /tmp/rssi77-bundle.tar.gz
```

**AP · shell**　在新的临时目录解包。目录已存在时先查明来源，不要覆盖旧试装。

```sh
mkdir -m 700 /tmp/rssi77-install &&
tar -xzf /tmp/rssi77-bundle.tar.gz -C /tmp/rssi77-install &&
/bin/sh /tmp/rssi77-install/lifecycle.sh check
```

会先看到包内各文件的 `OK`，最后应为：

```text
CHECKED: identity, firmware assets and bundle; no AP configuration changed
```

这一步核对设备身份、原厂模块、API、页面和安装包。看到 `STOP:` 或 Lua 错误就停止，不要继续激活。

**AP · shell**　检查通过后执行准备步骤。

```sh
/bin/sh /tmp/rssi77-install/lifecycle.sh prepare
```

它将包和原厂 API 备份放入 `/etc/gecoos/rssi77-stage`，在 AP 上从只读原件生成补丁，并核对结果是否与电脑预期一致。随后会在独立用户进程中运行一次 ARM 测试，显示耗时，并将秒数保存在暂存目录的 `native-test-seconds` 文件中。测试不改变当前无线运行状态。

输出应包含 `PASS 20960 native ARM userspace cases; live RF not exercised.` 和 `Native test took N seconds; allow this time during trial confirmation`，其中 `N` 是本机实测秒数。最后为：

```text
PREPARED: files staged; active Wi-Fi and startup configuration unchanged
```

到这里已经写入持久暂存目录，还没有切换已加载的驱动或安装启动钩子。记下本机测试耗时，下一节确认时还会执行一次，需要为它预留时间。测试失败或耗时过长、无法留出重连与核验时间时，先不要激活。保留原配置、`inventory.json`、`profile.json` 和包清单，以便之后逐台对照。

## 7. 重启试装，及时核验并确认

在这一节开始前，确认能在 AP 重启后重新打开系统控制台。初次启动的看门狗为 **360 秒，从启动钩子开始运行时计时**。设备选信道、启动网页、重连和确认中的 ARM 自测都占用这个时间；打开页面或登录并不会重新计时。根据上一节的实测耗时，为完成确认留足时间。

**AP · shell**　注意此处改用持久暂存目录中的脚本。

```sh
/bin/sh /etc/gecoos/rssi77-stage/lifecycle.sh activate
```

应看到下面一行，随后 AP 重启、当前连接断开。

```text
REBOOTING: confirm before the 360-second watchdog expires during the next boot
```

重连后，安装目录已经变为 `/etc/gecoos/rssi77`。

**AP · shell**　首次重连后直接执行确认。`confirm` 自带完整运行核验和 ARM 自测，通过后才保留后续启动标志。

```sh
/bin/sh /etc/gecoos/rssi77/lifecycle.sh confirm
```

成功时结尾应包含：

```text
Policy and all business interfaces verified
PASS 20960 native ARM userspace cases; live RF not exercised.
VERIFIED: new boot, module, policy, interfaces and CPU decision tests
CONFIRMED: future healthy boots will rearm the policy
```

脚本会核对确实经历了一次新启动、补丁摘要和挂载、启动钩子、近期运行状态，以及每个选定接口实际读回的门槛，并运行本机 ARM 指令测试。测试在独立用户进程中使用受控输入，**不代表手机已在真实空口收到拒接回应**。

也可以单独运行 `lifecycle.sh verify` 做只读核验，它不会确认试装。首次试运行按上面的 `confirm` 一次完成即可，避免在同一个限时窗口内重复自测。

只有最终出现 `CONFIRMED` 才完成试装确认；仅看到网页“运行中”或 `VERIFIED` 都还没有确认。不要自行创建 `armed` 或 `booting` 文件来绕过检查。没有确认，或启动健康检查失败时，看门狗会重启设备；已经消费的启动标志使下一次启动回到原厂驱动。

<details>
<summary>确认暂时失败或试运行超时后怎么办</summary>

如果无线还在选信道或接口未齐，`confirm` 的核验阶段可能报告运行尚未健康。保持当前设备范围，在剩余试运行时间内查看以下信息；不要用修改状态文件的方式让确认通过。

```sh
cat /tmp/rssi77-state
cat /tmp/rssi77-start.log
cat /tmp/rssi77-watch.log
```

运行状态中 `applied`、`total`、`present` 应相等，`driver=ready`、`mode=apply`，`policy` 应与配置的启停状态一致。默认配置的 `admit=-75 kick=-82 readback=-75`。超过 40 秒未更新的状态不算健康。

如果已自动回到原厂启动，保留目录会阻止再次直接 `prepare`。先保留日志和清单，按[恢复原厂](#restore)明确解除启动状态并核验，不要删掉身份或摘要检查来重试。新流程目前只支持干净的首次安装，不提供覆盖升级命令。

</details>

## 8. 在 AP 原生页面设置，验证重启后保持

**浏览器 · 目标 AP**　重新登录它自己的管理页，进入 **无线网络 → 基本设置 → 弱信号接入与剔除**。原生路由因版本不同而不同：7.1/7.2 为 `#/index/network/general`，8.0 为 `#/network/general`。已登录后也可在同一 AP 地址下打开 `/rssi77.html`。

1. 勾选“在本 AP 的业务 Wi-Fi 启用”，接入填 `-75`、剔除填 `-82`，点击“保存弱信号策略”。
2. 等待显示“运行中”，并确认“已应用 N/N 个接口”，其中 `N` 是 `profile.json` 中保留的接口数。“已保存，等待 AP 应用”仍需继续等待或排查。
3. 取消勾选并保存，确认显示“已关闭”。这会停止弱信号剔除，并将所选接口的接入参数恢复为 `-90`。安装文件和补丁仍在。
4. 按需要重新勾选启用，保存后再次确认“运行中”和 N/N。

页面修改只针对本 AP，以及构建时审核过的业务接口。接入和剔除都使用“严格低于”的比较；恰好 −75 dBm 可以通过信号检查，恰好 −82 dBm 不触发剔除。没有有效信号读数时不执行新增的信号拒接。剔除需要同一连接连续三次新的活动读数，并在断开前复查，休眠终端的旧读数不会反复计数。

**AP · shell**　第一次确认和页面启停都通过后，再正常重启一次。

```sh
sync
/sbin/reboot
```

重连后运行：

```sh
/bin/sh /etc/gecoos/rssi77/lifecycle.sh verify
```

应再次得到 `VERIFIED`。已确认安装在后续健康启动时自动重新设置启动标志，不需要每次执行 `confirm`。同时在浏览器确认面板的启停状态、阈值和 N/N，再回到 AC 查看这台 AP 和原有终端是否恢复连接。

至此可以处理下一台 AP，从它自己的备份和采集重新开始。更改 SSID、业务接口或升级固件后，需要重新核对配置；本流程不自动发现新接口，也不覆盖已有安装。

<a id="restore"></a>
## 9. 恢复原厂驱动与管理页面

需要暂时停用两道信号门槛时，用上一节的页面开关即可。要撤销开机加载并恢复原厂模块、API 和页面，则执行下面的恢复流程。

**AP · shell**　恢复命令会删除本项目的启动钩子及启用标志，然后重启。备份和安装目录保留。

```sh
/bin/sh /etc/gecoos/rssi77/lifecycle.sh restore
```

重启前应输出：

```text
REBOOTING: factory driver next boot; backup and package files retained
```

**AP · shell**　重连后，从保留目录验证恢复结果。

```sh
/bin/sh /etc/gecoos/rssi77/lifecycle.sh stock
```

成功结尾应为：

```text
RESTORED: factory module, API, page and new boot verified
```

这会核对恢复后的新启动、原厂驱动与页面摘要、启动钩子和标志已退出，以及无线已启动。再从原生页面和 AC 检查终端回连。`stock` 是只读验收命令，本身不会执行恢复。保留目录也会使安装器拒绝直接覆盖；需要再次安装或升级时，先评估现有记录与配置。

<details>
<summary>常见停止条件与对应含义</summary>

- **`Unsupported model / exact firmware build` 或原厂摘要不匹配**：当前构建不在已核对范围，或取得的文件不是这台 AP 的原厂资产。保留原件，停止安装。
- **`An installation already exists` / `Existing install/staging/hook`**：已有安装或暂存记录。不要覆盖它；先确认来源和恢复状态。
- **`No eligible bridged business AP interfaces`**：没有符合条件的广播 LAN AP 接口。核对无线是否启动、桥成员、SSID 与 UCI 配置。
- **`At least 8192 KiB free overlay space required`**：持久存储空间不足。不要删除不认识的系统文件来凑空间。
- **`AP reconstruction differs from the workstation build`**：AP 重建结果与预期不同。不要激活，也不要手动改摘要跳过。
- **`Incomplete business interfaces`、`Readback failed` 或页面长期显示等待应用**：实际业务接口与审核的清单不一致，或者驱动参数没有读回目标值。先核对接口和启动日志。
- **页面显示“尚未收到近期运行状态”**：状态已超过 40 秒或尚未生成。查看启动和常驻程序日志，不以旧的 N/N 值认定仍在运行。
- **输出文件或目录已存在**：生成器有意拒绝覆盖。保留原产物，为下一次电脑构建使用新的目录；AP 上的安装状态需要另行核对。

</details>

完整脚本职责见[源码与配置清单](source-map.md)。只想单独观察或前台剔除终端，可以使用[独立工具](shell-lab.md)；只研究一次启动的驱动实验，可看[单次启动试用](boot-trial.md)。
