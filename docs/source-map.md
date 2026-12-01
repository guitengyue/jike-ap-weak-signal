# 脚本、配置与执行位置

所属板块：[第一部分：免 root 加入弱信号剔除](no-root-weak-signal.md)。本页列出弱信号功能文件；独立的 SSH 持久化工具见[第三部分](root-ssh-persistence.md)。

本板块包含两道门槛的功能源码、AP 本地安装流程和测试。每个设备的地址、接口、SSID 与可选豁免 MAC 都由使用者填写或从自己的 AP 采集。原厂模块、管理员口令、配置备份不随仓库分发。

现场通过已登录的 Web 管理接口取得系统执行权限，未使用 SSH。触发该参数校验缺陷的请求形态与现场使用过的远程安装脚本收录在 [Web 命令注入通道](web-command-channel.md) 与 [`field/` 目录](../field/README.md)。下表是通用版文件，从系统命令和文件传输通道开始，详细操作见[安装指南](install.md)。

## 按执行顺序找文件

| 文件 | 在哪里运行 | 负责什么 |
| --- | --- | --- |
| [inspect.lua](../runtime/inspect.lua) | AP | 只读采集内核、设备身份、原厂文件摘要与候选业务接口 |
| [device.example.json](../examples/device.example.json) | 电脑编辑 | 单台目标的配置模板，无密码 |
| [device_profile.py](../tools/device_profile.py) | 电脑，由工具调用 | 核对型号、完整固件构建、身份及配置范围 |
| [make_profile.py](../tools/make_profile.py) | 电脑 | 合并目标配置与 AP 采集结果，拒绝不匹配或已有部署的设备 |
| [build_umac.py](../tools/build_umac.py) | 电脑 | 从匹配的只读原厂模块生成准入补丁，默认无 MAC 豁免 |
| [emit_ap_artifacts.py](../tools/emit_ap_artifacts.py) | 电脑 | 生成 AP 上使用的重建脚本与本机 ARM 测试 |
| [build_bundle.py](../tools/build_bundle.py) | 电脑 | 按单台配置生成安装包和摘要清单 |
| [lifecycle.sh](../runtime/lifecycle.sh) | AP | 检查、暂存、重启试装、验证、确认、恢复原厂 |
| [wifi-hook.sh](../runtime/wifi-hook.sh) | AP 启动时 | 在原厂无线模块加载前调用启动检查 |
| [start.sh](../runtime/start.sh) | AP | 消费启动标志、挂载模块、安装网页、启动守护和看门狗 |
| [state-lock.sh](../runtime/state-lock.sh) | AP，由启动和恢复脚本调用 | 让确认、超时回退和恢复依次提交启动状态，避免相互覆盖 |
| [rssi_kick_ap.lua](../runtime/rssi_kick_ap.lua) | AP 后台 | 设置并读回准入阈值，连续采样、复查后执行弱信号剔除 |
| [web/](../runtime/web) | AP Web 服务 | 沿用原管理员会话，显示状态、保存两道门槛并嵌入原页面 |

`build.lua`、`native_test.lua`、`profile.lua`、`profile.env` 和网页 `config.js` 由生成器按配置产生。仓库保存生成它们的源码，实际产物放在使用者的私有构建目录。

## 哪份配置控制什么

**电脑端 `profile.json`** 记录目标地址、型号、固件版本、管理 MAC、SoC 序列、业务接口与 SSID、初始门槛，以及可选的一台豁免终端。它会含有你的网络信息，请保存在已被 Git 忽略的 `private/` 目录。

**AP 的 `profile.lua` 与 `profile.env`** 是构建器生成的设备身份与运行配置。`business` 只选择供终端使用的 AP 接口；程序会在运行时再次核对 UCI、LAN 网桥成员、实时接口类型和 SSID。回程、上联、救援及不符合条件的接口不应用策略。

**AP 的 `policy.conf`** 是一行两个整数，默认 `-75 -82`。网页修改的是这份文件。`0 0` 代表关闭两项策略，准入寄存器恢复为原厂路径的 `-90`。关停策略后，补丁模块仍已加载；恢复原厂模块需运行恢复命令并重启。

**`exempt_mac`** 同时进入构建的接入判断和后台剔除判断。它只跳过新增的两道信号门槛，原 Wi-Fi 认证仍然执行。默认 `null`，不豁免任何设备。修改豁免或接口绑定需要重新生成安装包；当前安装器会拒绝覆盖已有部署，请先恢复并保留旧包，按安装指南处理。

## 启动与恢复过程

1. `prepare` 向持久目录暂存文件、备份原管理 API，在 AP 上重建模块，并在独立进程中运行 ARM 判断测试、记录耗时。
2. `activate` 安装启动钩子、写入 `trial` 标志并重启。
3. 新启动先把 `armed` 移成 `booting`，再挂载补丁。没有有效标志时沿用原厂模块。
4. 新驱动、全部业务接口、后台状态和管理页通过检查后标记健康。首次试装仍需执行 `confirm`。
5. 确认后写回 `enabled`。后续每次启动也要通过健康检查才为下次启动重新启用。
6. 看门狗到期仍有 `booting` 时正常重启。因为没有重新生成 `armed`，下次使用原厂模块。
7. `restore` 解除本项目的启动钩子和标志，正常重启；`stock` 检查新的启动 ID、原厂模块、API、页面和无线接口。

该机制依赖设备仍能执行启动脚本和正常重启。内核卡死、断电或无法访问管理口时仍需本地恢复条件。没有在线强制卸载无线驱动的步骤。

## 独立实验与测试

- [前台剔除工具](../tools/rssi_kick.lua)与[测试](../tests/test_kick.lua)可单独使用，不安装网页或常驻服务。
- [单次启动示例](../examples/00-rssi-trial.sh)用于研究模块装载，不与整套安装包混用。
- [驱动仿真测试](../tests/test_umac.py)验证真实 ARM 指令的阈值、无效读数和豁免边界。
- [验证指南](verification.md)区分离线测试、AP 本机测试、业务连接验证与真实空口抓包。
