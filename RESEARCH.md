# 更妙的方法：把「写一个标记文件」升级成「root 文件系统读写代理」

研究对象：[xtawa/youdao-dict-crack-mtp](https://github.com/xtawa/youdao-dict-crack-mtp)
（有道词典笔 · 词典笔 OS · MTP 路径穿越解锁，issue #2 实测 OS 3.4.5 可用）。

本目录是研究结论 + 可运行工具。工具已在本机用「忠实复刻的假设备」全链路验证（26 项 pytest + 12 项 selftest，变异抽检 4/4 被杀死），**未在真机上跑过**——真机第一步见 §7。

---

## 0. 一句话结论

原仓库只用了这处缺陷最窄的一种原语：**在 `/tmp` 写一个 0 字节标记文件**，而且绑死 Windows + WPD + comtypes，重启即失效。

同一处缺陷（设备端 `sprintf("%s/%s", 父目录, 文件名)` 无净化）实际给出的是一整套 **root 权限文件原语**：创建/覆盖、mkdir、unlink、同文件系统任意移动、**非破坏的存在性探测**、stat 校验。把它和一个「开机钩子」组合起来，可以做到：

> **一次 USB 连接、零 ADB 密码、跨重启永久解锁**，并且可以完全离开 Windows（Linux / macOS / 安卓 OTG 走 raw MTP 协议）。

---

## 1. 原方法解剖

### 1.1 仓库做了什么

| 落点 | 动作 |
|---|---|
| `youdao-dict-crack-mtp/unlock_mtp.py:49-51` | 设三个 WPD 属性：`PARENT`=Music 目录、`NAME`=`.adb_auth_verified`、`ORIGINAL_NAME`=`../../../../tmp/.adb_auth_verified` |
| `unlock_mtp.py:55` | `CreateObjectWithPropertiesAndData` 建对象并提交 0 字节流 |
| `unlock_mtp.py:65` | 用 `adb shell id` 验证 `uid=0(root)`，并 `stat -f -c %T /tmp` 证明落在 tmpfs |
| `wpd_pen.py:22` | 属性 pid：`PARENT=3, NAME=4, FORMAT=6, CONTENT_TYPE=7, SIZE=11, ORIGINAL_NAME=12` |
| `wpd_pen.py:40` | 只认 `vid_2207&pid_0011&mi_00`（瑞芯微 MTP 功能） |

### 1.2 缺陷本体（设备端代码级证据）

设备端的 MTP responder 与 **uMTP-Responder 1.3.10** 的行为逐行吻合（两份源码：`viveris/uMTP-Responder` 的 `umtprd-1.3.10` 与 `master`，拉取命令见 §9）：

| 证据 | 内容 |
|---|---|
| `src/mtp.c:218` / `:298` | 从 ObjectInfo 数据集偏移 **0x34** 读文件名（1 字节长度 + UTF-16LE，含结尾 NUL） |
| `src/mtp.c:250` / `:327` | `sprintf(tmp_path, "%s/%s", parent_folder, tmp_str)` —— **纯字符串拼接，零净化** |
| `src/mtp.c:253` | 目录分支：`mkdir(tmp_path, 0700)` |
| `src/mtp.c:334` | 文件分支：`open(tmp_path, O_WRONLY|O_CREAT|O_TRUNC, 0600)` —— **命中即截断** |
| `src/fs_handles_db.c:529` | `build_full_path()` 同样按「父链 + 名字」拼路径，句柄表里存的就是带 `..` 的名字 |
| `src/mtp_sanitize.c:147`（上游 master） | 已修版本直接 `strstr(str,"..")` 拒绝；`:103` 拒绝 `/ \ : * ? " < > | ;` |

结论：设备跑的是**未净化**版本；缺陷与 **CVE-2014-7954**（Android `MtpServer::doSendObjectInfo` 的 `..` 穿越）同类。

判定真机是否就是 uMTP 系：`mtproot info` 看 `GetDeviceInfo` 的 operations 里有没有 uMTP 私有扩展 `0x95C1 / 0x95C2 / 0x95C3 / 0x95C4 / 0x95C5`（`src/mtp_support_def.c`）。

### 1.3 为什么 `ORIGINAL_NAME` 管用（以及一个待确认点）

设备只认数据集 0x34 的文件名字段；uMTP 1.3.10 里 `0xDC0C` 是 `ALLOWED_FOLDER_CONTENTS`（`inc/mtp_constant.h:153`），**不是**名字。所以 WPD 的 `WPD_OBJECT_ORIGINAL_FILE_NAME`(pid 12) 被写进了数据集文件名字段，设备拿它拼路径——这就是仓库那三行属性的原理。

待确认：仓库同时设了 `NAME`(pid 4)=`.adb_auth_verified`。如果设备两个名字都认，`Music/` 下会多出一个同名文件。真机跑完 `mtproot tree` 一看即知。**本工具的 raw MTP 后端只发一个名字，没有这个歧义**。

### 1.4 仓库自带的两个关键线索

- `youdao-dict-crack-mtp/tools/ota-block/skip_login.sh` 头部注释：`called by the stock S99_run_test_scripts` —— **原厂开机脚本会执行 `/userdata` 下的脚本**。
- `youdao-dict-crack-mtp/tools/ota-block/control.sh` 往 `/userdata/ota-block` 写文件并 `mount --bind` 覆盖 `/usr/bin/ota_mgr` —— `/userdata` 可写且持久。

这两条正是「持久化」的落点。

---

## 2. 原语矩阵：同一处缺陷到底能干什么

| 能力 | MTP 操作 | 设备端落点 | 能否出存储 | 破坏性 | 备注 |
|---|---|---|---|---|---|
| 创建 / 覆盖文件 | `SendObjectInfo` 0x100C | `mtp.c:327-334` | ✅ | **O_TRUNC：目标存在即清空** | 新文件固定 `0600 root:root` |
| 写数据 | `SendObject` 0x100D | `mtp_op_sendobject.c` | ✅ | 写刚建的对象 | |
| 偏移写 | `SendPartialObject` 0x95C2 | `mtp_op_sendobject.c` | 仅我们建的对象 | 无 | **不能做无损打补丁**：handle 只能靠 SendObjectInfo 拿，而那一步已经截断 |
| 截断 | `TruncateObject` 0x95C3 | `mtp_op_truncateobject.c:72` | 同上 | 破坏 | 同上 |
| 建目录 | `SendObjectInfo`(format 0x3001) | `mtp.c:250-253` | ✅ | 无 | 目标已存在 → `EEXIST` → `ACCESS_DENIED` |
| 删除 | `DeleteObject` 0x100B | `mtp_ops_helpers.c:189-221` | ✅（**仅文件**） | 破坏 | 目录拿不到 handle（`EISDIR`），删不了目录 |
| 改名 / 移动 | `SetObjectPropValue` 0xDC07 | `mtp_properties.c:449-505` | ✅（同文件系统） | 覆盖目标 | `rename()` 保留 mode |
| 读 | `GetObject` 0x1009 / `GetPartialObject` 0x101B | `mtp_op_getobject.c` | ❌ | — | handle 只能来自 SendObjectInfo（已截断）或存储内枚举 → **只能读存储内文件** |
| **存在性预言机** | mkdir 探测 + 立即删除 | 本工具新增 | ✅ | **非破坏** | 见 §4.3 |
| **stat 校验** | `GetObjectInfo` 0x1008 | `mtp_datasets.c`（内部 `stat64`） | ✅ | 无 | 写后校验大小 |

一句话：**root 权限的 create / truncate / mkdir / unlink / rename + 非破坏探测 + stat 校验**，唯一缺的是「存储外无损读」。

---

## 3. 原方法的四个硬伤

1. **绑死 Windows**：WPD + comtypes + 一个 whl 轮子；Linux / macOS / 安卓 OTG 一条路都没有。
2. **重启即失效**：`/tmp` 是 tmpfs（仓库自己的 proof 里写着 `tmpfs`），README 也承认「每次重启都要重新执行」。
3. **只用了最窄的一种原语**：写一个 0 字节文件。没有写后校验、没有回滚、没有探测能力，失败了只能靠 `adb id` 猜。
4. **持久化那一半反而要先有 root shell**：`ota-block` 的三个脚本得靠 `adb push` 进去——而 `adb` 正是要破解的东西。

---

## 4. 更妙的方法（三层）

### 4.1 L1 · 免 PC / 免驱动：直接说 MTP 协议

`mtpproto.py` + `transport.py` + `mtpclient.py` 用纯 Python 实现 MTP 容器与 ObjectInfo 数据集，走 libusb 直连（Linux / macOS / 安卓 OTG + Termux 都能跑）。收益：

- 跨平台，**可以拿手机当主机**，不用电脑；
- 只发一个文件名字段，没有 WPD 双属性歧义；
- 能发 WPD 表达不了的请求：mkdir 探测、偏移写、改名、截断。

Windows 上 MTP 接口被 WPD 占着，所以保留 WPD 后端（免驱动）；它的 create/write 沿用仓库已在真机跑通的调用，listing / mkdir / delete / read 标注为未在真机验证。

### 4.2 L2 · 一次会话永久化（核心）

```
mtproot doctor                     # 环境 + 设备 + 穿越能力自检（顺带识别已修复固件）
mtproot tree                       # dump 存储树：唯一免 root 的读通道
mtproot probe /userdata/test_scripts      # 非破坏确认钩子目录存在（不需要 root）
mtproot persist --hook /userdata/test_scripts/10-mtproot.sh
# 重启 → 标记自动重建 → adb shell 直接 root，不再需要 MTP，也不再需要密码
```

要点：

- 钩子内容只有一行「标记不存在就创建」，写进去的是**开机脚本会 `sh` 调用的文件**；
- 我们新建的文件是 `0600`、**没有执行位**，所以必须被 `sh <file>` 调用而不是直接执行——`youdao-dict-crack-mtp/tools/ota-block/skip_login.sh` 的注释说明原厂就是这么调的；
- 更狠的变体：覆盖一个**本来就在跑**的脚本（覆盖保留原 mode，所以执行位还在），但那会毁掉原脚本，需 `--force`，默认不做。

### 4.3 L3 · 原语全开 + 安全护栏

- **非破坏存在性预言机**（原方法完全没有的能力）：先探测父目录是否可写（建一个唯一名目录再删掉），再对目标 `mkdir`——成功说明目标不存在（顺手删掉），`ACCESS_DENIED` 说明目标已存在。于是可以在**没有 root、不毁任何数据**的前提下摸清设备文件系统：哪些路径存在、哪块分区可写、开机脚本在哪。
- **写后校验**：`GetObjectInfo` 内部 `stat64`，写完立刻核对大小，不一致就报错——不会「以为写上了」。
- **危险路径默认拒绝**：`/dev` `/proc` `/sys` `/boot` 一律拒写，要 `--allow-dangerous`。
- **覆盖已有文件默认拒绝**：因为 `O_TRUNC` 不可逆，且存储外读不回原内容。
- **全量 journal**：每次变更记路径 / 字节数 / sha256 / handle / 目标原本是否存在。
- **patched 检测**：`selfcheck()` 区分「固件已修」和「可用」，避免对着修复版固件瞎试。

### 4.4 可选变体：自己设密码

如果能定位到鉴权脚本或哈希文件，同一套原语可以直接覆盖它（自己设一个已知密码，持久化）。路径未知，需要先用 §4.2 拿一次 root 去读脚本——列入 §7 现场清单。

---

## 5. 风险与边界

- **O_TRUNC 不可逆**：`SendObjectInfo` 一旦命中已存在文件，内容立刻清空；存储外读不回来，所以工具默认拒绝覆盖。
- **探测会短暂建目录**：可写父目录里会出现 `.mtproot-probe-*`，正常流程立刻删除；中途断线可能留下空目录（无害，可再删）。
- **新建文件没有执行位**（0600）。
- **写块设备会变砖**：`/dev/block/*` 默认拒绝；本工具不提供分区写入路径。
- **固件更新可能覆盖钩子**：需要时用 `mtproot write` 把仓库 `tools/ota-block` 的三个脚本（`youdao-dict-crack-mtp/tools/ota-block/`） + `enabled` 落进 `/userdata/ota-block`。
- **做不到的事**：MTP 无法无损读取存储外的文件（§2 已证），要读只能先拿 root。

---

## 6. 已验证 / 未验证

| 项 | 状态 | 证据 |
|---|---|---|
| 协议编码（0x34 文件名、0x08 大小、长度字节含 NUL、容器解析） | ✅ 已验证 | `tests/test_wire.py` 7 项 |
| 全部原语在忠实复刻的假设备上 | ✅ 已验证 | `tests/test_primitives.py` 19 项 + `mtproot selftest` 12/12 |
| 测试能失败（变异抽检） | ✅ 4/4 被杀死 | 去掉 `../` → 10 失败；预言机恒 False → 4；去掉写后校验 → 1；delete 不删 → 1 |
| 设备 responder 是否就是 uMTP 1.3.10 | ❌ 未验证 | 真机 `mtproot info` 看 operations 是否含 0x95C1/0x95C2/0x95C3 |
| libusb 真机链路 | ❌ 未验证 | 本机无设备 |
| WPD 后端 create/write | ⚠️ 沿用仓库真机已跑通的调用 | `youdao-dict-crack-mtp/unlock_mtp.py:49-55` |
| WPD 后端 listing / mkdir / delete / read | ❌ 未验证 | 需真机 |
| 开机钩子的真实路径 | ❌ 未验证 | 需真机 `tree` + `probe` |

---

## 7. 真机第一步（三条命令）

```bash
python mtproot.py doctor     # 依赖 / adb / 设备 / 穿越能力
python mtproot.py info       # GetDeviceInfo + 自检（判定 responder 家族）
python mtproot.py tree       # dump 存储树，找开机脚本线索
```

然后 `probe` 候选钩子目录，确认后 `persist`。全程不动 `/dev`、不动已有文件（除非显式 `--force`）。

---

## 8. 证据索引

```
youdao-dict-crack-mtp/unlock_mtp.py:49-51,55,65      原方法的三属性 + 建对象 + 校验
youdao-dict-crack-mtp/wpd_pen.py:22,40               WPD 属性 pid / 设备匹配串
youdao-dict-crack-mtp/tools/ota-block/skip_login.sh  「原厂 S99_run_test_scripts 会调用」
uMTP-Responder@umtprd-1.3.10:src/mtp.c:218,250,253,298,327,334
uMTP-Responder@umtprd-1.3.10:src/fs_handles_db.c:529,601
uMTP-Responder@umtprd-1.3.10:src/mtp_properties.c:449,505
uMTP-Responder@umtprd-1.3.10:src/mtp_operations/mtp_ops_helpers.c:189,221
uMTP-Responder@umtprd-1.3.10:src/mtp_operations/mtp_op_truncateobject.c:72
uMTP-Responder@master:src/mtp_sanitize.c:103,147   上游修复口径
```

---

## 9. 证据来源与复现

文中的 `文件:行号` 指向下面两棵树，可原样复现：

```bash
git clone --depth 1 https://github.com/xtawa/youdao-dict-crack-mtp.git
git clone https://github.com/viveris/uMTP-Responder.git
git -C uMTP-Responder checkout umtprd-1.3.10      # 设备端行为对应的版本
git -C uMTP-Responder fetch origin master && git -C uMTP-Responder checkout origin/master   # 已修复版本
```

| 简称 | 仓库 | 版本 |
|---|---|---|
| `youdao-dict-crack-mtp/` | xtawa/youdao-dict-crack-mtp | main |
| `uMTP-Responder@umtprd-1.3.10:` | viveris/uMTP-Responder | tag `umtprd-1.3.10` |
| `uMTP-Responder@master:` | viveris/uMTP-Responder | master（已含 `mtp_sanitize.c`） |

第三方源码不随本仓库分发。
