# 老主板（AMD K10）Windows 安装媒体 · Rust 定制与注入工具

目标机器：华硕 M5A97 LE R2.0 + 羿龙 II X4 955（K10 "Deneb"）+ Legacy BIOS + 无 TPM + 8 GB 内存（只认到 3.9 GB）。
要它能把系统装完并且开机。

上游是 [j0912hq7-Labs/Rewriting-Windows-11-in-Rust](https://github.com/j0912hq7-Labs/Rewriting-Windows-11-in-Rust)
的 S2C SV09 预览发布（Arke 外壳、Argus 任务管理器等桌面层用 Rust 重写，内核与驱动仍是微软的）。
这个分支不改它的 Rust 桌面，只做两件事：**把安装媒体改到老板子走得完**，以及
**用一个 Rust 工具替掉手工 reg / DISM 拼装**。上游自己那份说明留在 `README.upstream.md`。

## 结论先说

- **19044（Win10 IoT LTSC 2021）这一代基座，指令集层面老板子可用**：`boot.wim` 索引 2 里开机真正会跑到的
  33 个文件逐条反汇编，SSE4.1 一条没有，SSE4.2 只有 `winload` 的 6 条，且全在 CPUID 探测函数三跳之内；
  存储 / USB / 文件系统 / 会话 / 图形栈的 `fault_total` 全为 0。
- **SV09/29716 不能当 K10 的基座**：同一组文件里 SSE4.2 出现在 `ntoskrnl.exe` 26 条、`ntdll.dll` 26 条、
  `win32kbase.sys` 5 条 `pcmpistri`、`winload` 16 条、`services.exe` 2 条。内核态 #UD 绕不过去，
  LabConfig、应答文件、注册表都改不动指令集。
- **还没证的那一步**：静态扫描看不见微软跨模块挑 SIMD 变体的那层（19044 的 `ntdll.dll` 里一条 CPUID 都没有，
  却有 5 条 faulting 编码，特性位是内核写进 `KUSER_SHARED_DATA` 的）。所以"扫到 0"是强证据、
  "扫到非零"不等于一定会执行。最终判据只有两条：**实板启动**，或在能屏蔽 CPUID 位的虚拟机里跑。
  这条仍然开着，见 `docs/LEGACY-BUILD-PLAN.md` 第 0 节与 P3。

## 一条命令打包

```bash
pip install capstone                                   # 只有扫描工具用，产物里没有第三方依赖
bash tools/package-release.sh --out dist               # 编译 -> 闸门 -> 哈希 -> zip
bash tools/package-release.sh --out dist --ref F:/s2c/media/cpucheck.exe
```

`--ref` 是拿已经落在 U 盘上那份做对照：只允许 COFF / 调试目录的 TimeDateStamp、PE checksum 和 RSDS
code-view GUID 变化，`.text` 差一个字节就中止打包。GitHub Actions 每次跑的是同一个脚本，
外加"清掉 cpucheck 的产物重链一次，两次必须只差链接元数据"——不需要往仓库里塞二进制当基准。

CI 的产物**不是**盘上那一份：runner 自带 rustc 1.100.1，这台机器是 1.97.1，同一份源码链出来的
`cpucheck.exe` 大小就不同（盘上 231,424 字节，runner 237,568 字节）。所以 `dist/SHA256SUMS.txt`
（相对路径带 `bin/` 前缀，在 `dist` 根目录 `sha256sum -c SHA256SUMS.txt` 就能核）只对那一次构建有效；
要核对 U 盘上那份，用 `--ref` 让 `tools/ref-diff.py` 按 PE 字段比，而不是比哈希。


## 里面有什么

| 路径 | 是什么 |
| --- | --- |
| `winject/` | Rust 写的离线注入器。只操作已解盘目录里的注册表 hive 和文件，不挂载映像。`inject` / `verify` / `hash` |
| `tools/cpucheck/` | Rust 写的纯 CPUID 读取（不写任何东西），U 盘根目录那份。用 `-C target-feature=+crt-static`，因为目标镜像的 System32 里没有 `vcruntime140.dll` |
| `tools/isa-check.py` | 逐条反汇编找非基线编码，并按 CPUID 探测函数做三跳可达性 |
| `tools/crt-dispatch.py` `stub-dispatch.py` `simd-attribution.py` `imports-diff.py` `source-gate.py` | 判定"这段非基线代码是被门控的还是必走的"，以及 API 面与源码层面的对照 |
| `tools/ref-diff.py` | 两次构建的逐字节对比，按 PE 字段解释每一个差异 |
| `tools/package-release.sh` | 上面这些的调用顺序：编译、闸门、README 对账、`SHA256SUMS.txt`、`manifest.json`、zip |
| `tools/readme-claims.py` | 把 `tools/MEDIA-README.txt` 第七节写成中文的指令集数字用正则读回来，和 `work/evidence/` 的 JSON 对账 |
| `tools/collect-boot-evidence.sh` `summarize-isa.py` | 重新生成 `work/evidence/{19044,sv09}-boot-chain.*`，头部记录扫描器自身的 SHA-256 |
| `tools/MEDIA-README.txt` `drivers-README.txt` `autounattend-legacy.xml` `legacy-install.cmd` | 随媒体的东西。`MEDIA-README.txt` 在仓库里是 UTF-8，落到盘上转 GBK+CRLF（WinPE 控制台是 GBK） |
| `tools/build-media.sh` `stage-ltsc-media.sh` `make-usb.cmd` | 出盘三步：SV09 那套要改 `boot.wim` 并切分卷；19044 那套只搬运不改，拷完自己按 SHA-256 和 ISO 逐字节对，对不上就中止；`make-usb.cmd` 分区、复制、写引导，盘号仍要人重打 |
| `tools/autounattend-ltsc.xml` `MEDIA-README-ltsc.txt` | 19044 那张盘的应答文件和盘上说明。里面**没有** `LabConfig`：19044 没有那五项检查 |
| `plans/*.plan.tsv` | winject 的注入计划，注释里带实测出处 |
| `docs/LEGACY-BUILD-PLAN.md` | P0–P7 的门槛表和已经推翻的说法 |
| `tools/test-winject.sh` | 端到端套件，钉住上面每一条说法 |

## 两块媒体，两条路

| | SV09 / 29716 | LTSC / 19044 |
| --- | --- | --- |
| 基座 | 上游 RustWindows11 S2C 预览版，`boot.wim` 和系统镜像都动过 | 微软原版 LTSC 2021 ISO，`sources` 里的 wim 一个字节没改 |
| K10 上走安装程序 | 界面起得来，内核态 #UD 装不完（`ntoskrnl` 26 条、`ntdll` 26 条 SSE4.2，见「结论先说」） | 静态判据上装得完：33 个引导链文件 SSE4.1 全 0，SSE4.2 只剩 `winload` 6 条且都在 CPUID 探针后面。**真机启动仍未验** |
| `LabConfig` 五项绕过 | 需要，四处写满 | 不需要，19044 没这套检查 |
| 单个文件超 4 GiB | 是，所以切成 3900 MB 分卷 | 否，`install.wim` 3.78 GiB 直接进 FAT32 |
| 出盘命令 | `tools/build-media.sh` -> `tools/make-usb.cmd` | `tools/stage-ltsc-media.sh` -> `tools/make-usb.cmd` |

19044 那条路（`I:` 是挂载的 ISO，`3` 是 U 盘的盘号）：

```bash
bash tools/stage-ltsc-media.sh /i /f/s2c/ltsc-media    # 复制 + 逐字节校验 + 加工具层
tools\make-usb.cmd 3 FAT32 F:\s2c\ltsc-media          # 分区、复制、写引导
```

实测这次出盘：盘上 913 个文件 / 5,039,579,047 字节，与暂存树逐文件同大小，
多出来的只有 Windows 自己建的 `System Volume Information\WPSettings.dat`（12 字节）；
`install.wim`、`boot.wim`、`cpucheck.exe`、`winject.exe`、`autounattend.xml`、`MEDIA-README.txt`
六个文件在盘上重算 SHA-256，全部与暂存树一致；MBR `55aa`、分区活动标志 `80`、
引导代码非零字节 379，FAT32 引导扇区里有 `BOOTMGR` 字样。

## 明确不放进来的东西

- **微软的 ISO / WIM / ESD / VHD 和安装分卷**：体积不进版本库，而且要用原版就从微软媒体创建工具拿，
  自己核 SHA-256。`.gitignore` 把 `*.iso *.wim *.swm *.esd *.vhd *.vhdx` 全挡了。
- **上游 S2C 发布的完整源码树**（`upstream-source/`，约 120 MB）：本地只用来核哈希和读它自己的门控写法。
- **中转下载脚本**（`tools/s2c-*.sh`、`relay-*`）：里面有一台 VPS 的地址和私钥路径。
- **激活、KMS、许可证绕过**：一样都没有。`LabConfig` 那五项是安装程序的**硬件检查**（TPM、Secure Boot、
  CPU、内存、存储），跟授权无关；授权请自行准备。

## 用法要点

`cpucheck.exe` 的退出码说的是 **SV09/29716 那张镜像**能不能起，不是这块 CPU 的总评；它按两种基座分别给结论。
K10 上正常会看到 `SV09 BOOTABLE / Setup FAIL / 19044 BOOTABLE`，退出码 0。

`winject` 的用法（`W:\` 是已经 `dism /Apply-Image` 解好的分区）：

```
winject inject --root W:\ --plan plans\legacy-image.plan.tsv --report report.json
winject verify --root W:\ --plan plans\legacy-image.plan.tsv
```

**树的准备是脚本化的，写盘那一步不是**：`tools/make-usb.cmd` 会对整块盘 `clean`，所以"哪一块盘才是那个 U 盘"必须由人回答——它打印 `list disk` / `list volume`，然后要你把盘号重打一遍才动手。往物理盘落盘的 `legacy-install.cmd` 同样要现场确认盘号。这两步都不出现在 CI 里。

## 来源与许可

许可证全文在 `LICENSE`（AGPL-3.0，逐字节等于 GNU 官方的 `agpl-3.0.txt`）；上游归属、可执行文件的
对应源码怎么取、以及哪些东西是故意不进仓库的，写在 `NOTICE`。这里只留读者最需要当场知道的几条：

- **本仓库自己的内容按 AGPL-3.0-only 发布**（`winject/`、`tools/cpucheck/`、`tools/*.py`、`tools/*.sh`、
  `tools/*.cmd`、`docs/`、`plans/`）。标 `-only` 而不是 `-or-later`，是因为 `patches/legacy-no-cf.diff`
  的上下文行本身就是上游 Arke `shared/s2c-win-hardening/src/lib.rs` 的源码，而 Arke 是 AGPL-3.0-only——
  衍生作品没有"或以后版本"这个选项可挑。
- **镜像里那五个 Rust 程序不是这里写的**：Arke 是 AGPL-3.0-only，Argus 是 AGPL-3.0-or-later，取自
  WinRust 和 rustyfiles 的部分保留 MIT，版权归上游作者；`README.upstream.md` 是上游项目说明的原文存档。
  仓库里不含那两棵源码树（约 120 MB，`.gitignore` 排除），只含上面那份补丁的上下文行。**把装着
  Arke/Argus 的系统交给别人时，同时给出他们的对应完整源码是交付方的义务**，本仓库不代做这一步。
- **压缩包里的两个 exe 有对应源码**：`winject.exe` 和 `cpucheck.exe` 都是零依赖 crate（两个
  `Cargo.lock` 各只有 1 个 `[[package]]`），链接进来的第三方代码只有 rustc 标准库（MIT OR
  Apache-2.0）和被 `+crt-static` 静态链接的 MSVC CRT（受微软发行条款约束，不以源码提供）；
  对应完整源码就是 `manifest.json` 里 `generated_from` 记的那个提交的整棵树。`LICENSE` 和 `NOTICE`
  现在跟着 zip 一起发，不再只存在于仓库里。
- **没有任何激活、KMS 或许可证绕过工具**：`LabConfig` 那五项关掉的是安装程序的硬件检查
  （TPM、Secure Boot、CPU、内存、存储），和授权无关，系统授权自行准备。微软的 ISO、镜像和更新
  一律不重新分发——出盘要的是使用者自己下载、自己核对哈希的原版媒体。

