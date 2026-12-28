# mtproot

有道词典笔（词典笔 OS）MTP 路径穿越 → root 文件系统原语工具箱。
研究结论见 [RESEARCH.md](RESEARCH.md)。

```bash
python mtproot.py selftest      # 不用设备：对着内置假设备把整条链跑一遍
python mtproot.py doctor        # 依赖 / adb / 设备 / 穿越能力自检
python mtproot.py info          # GetDeviceInfo + 自检
python mtproot.py tree          # dump 存储树（唯一免 root 的读通道）
python mtproot.py probe /etc/init.d/S99_run_test_scripts   # 非破坏存在性探测
python mtproot.py unlock        # 写 /tmp/.adb_auth_verified 并用 adb 验证
python mtproot.py persist --hook /userdata/test_scripts/10-mtproot.sh   # 开机自动重建标记
python mtproot.py write /tmp/x ./local-file
```

## 命令

| 命令 | 作用 | 破坏性 |
|---|---|---|
| `selftest` | 内置假设备上跑全部原语，12 项检查 | 无（只动临时目录） |
| `doctor` | python 依赖、adb、设备、穿越能力 | 无 |
| `info` / `tree` | 设备信息 / 存储树 | 无 |
| `probe PATH` | 目标路径是否存在（父目录可写时才给结论） | 无（探测目录建完即删） |
| `unlock` | 写 0 字节标记 + `adb shell id` 验证 | 只写 `/tmp` |
| `persist --hook PATH` | 写开机钩子，每次开机重建标记 | 新建文件；已存在则拒绝，除非 `--force` |
| `write PATH LOCAL` | 创建 / 覆盖设备文件 | 覆盖需 `--force` |
| `mkdir PATH` / `delete PATH` / `move HANDLE PATH` | 建目录 / 删文件 / 移动存储内对象 | delete 不可逆 |
| `journal` | 打印变更日志（路径、字节数、sha256、handle） | 无 |

全局选项：`--backend {auto,libusb,wpd}`、`--ups N`（穿越层数，默认 8）、`--journal PATH`、
`--allow-dangerous`（放行 `/dev` `/proc` `/sys` `/boot`，可能变砖）。

> **Git Bash 提醒**：以 `/` 开头的设备路径参数会被 MSYS 路径转换改写成 `C:/Program Files/Git/...`。
> 用 `MSYS2_ARG_CONV_EXCL='*' python mtproot.py write /tmp/x ./f` 或改用 cmd / PowerShell。

## 后端

| 后端 | 平台 | 状态 |
|---|---|---|
| `libusb` | Linux / macOS / 安卓 OTG | 协议层已验证；真机未跑 |
| `wpd` | Windows（免驱动） | create/write 沿用原仓库真机已跑通的调用；listing/mkdir/delete/read 未在真机验证 |

## 安全护栏

- 覆盖已存在文件默认拒绝（`O_TRUNC` 不可逆，且存储外读不回原内容）。
- `/dev` `/proc` `/sys` `/boot` 默认拒写。
- 每次写入后用 `GetObjectInfo`（内部 `stat64`）核对大小，不一致即报错。
- 所有变更写 journal，可回溯。
- `selfcheck` 能识别已修复固件（穿越被拒），避免瞎试。

## 目录

```
mtpproto.py        MTP 容器 / ObjectInfo 数据集 / 字符串 / 数组
transport.py       LoopbackTransport（假设备）· LibusbTransport（真机）
mtpclient.py       原始 MTP 发起端，一个方法一个操作码
fake_responder.py  忠实复刻 uMTP-Responder 1.3.10 语义的假设备（含 sanitize 开关）
primitives.py      穿越名、非破坏预言机、写/校验、mkdir、delete、move、journal、自检
wpdbackend.py      Windows WPD 后端
mtproot.py         CLI
tests/             26 项 pytest（协议层 + 原语层 + 负例）

证据（第三方源码的拉取命令与行号索引）见 RESEARCH.md §9。
```

## 测试

```bash
python -m pytest tests -q          # 26 passed, 1 skipped（Windows 上跳过 chmod 用例）
python mtproot.py selftest         # 12/12 checks passed
```

变异抽检（4/4 被杀死）：去掉 `../` → 10 失败；预言机恒 False → 4 失败；去掉写后校验 → 1 失败；
delete 不真删 → 1 失败。

## 依赖

```bash
pip install pyusb        # raw MTP 后端（另需系统 libusb-1.0）
pip install comtypes     # Windows WPD 后端
```

adb（platform-tools）只用于 `unlock` 的结果验证；找不到时可用环境变量 `MTPROOT_ADB` 指定全路径。

## 免责

仅用于自有设备的学习研究。写错分区、覆盖系统文件可能导致设备无法启动；工具默认拒绝危险路径与覆盖操作，
但一旦显式放开，风险自负。
