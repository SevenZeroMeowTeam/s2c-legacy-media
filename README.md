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
| `plans/*.plan.tsv` | winject 的注入计划，注释里带实测出处 |
| `docs/LEGACY-BUILD-PLAN.md` | P0–P7 的门槛表和已经推翻的说法 |
| `tools/test-winject.sh` | 端到端套件，钉住上面每一条说法 |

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

**写 U 盘没有自动化**：`tools/make-usb.cmd` 是给人用的，因为"哪一块盘才是那个 U 盘"必须有人回答。
同样，往物理盘上落盘（`legacy-install.cmd`）需要人在现场确认盘号，这两步都不会出现在 CI 里。

## 来源与许可

- `README.upstream.md` 是上游 S2C 项目说明的原文存档，只用来说明镜像里那五个 Rust 程序是什么：Arke 是
  AGPL-3.0-only，Argus 是 AGPL-3.0-or-later，取自 WinRust 和 rustyfiles 的部分保留 MIT，版权归上游作者。
  这个仓库里不含他们的源码，也不含微软的源码。
- 这个分支自己写的部分（`winject/`、`tools/cpucheck/`、`tools/*.py`、`tools/*.sh`、`docs/`、`plans/`）是这几次
  测量与打包的产物。**没有任何激活、KMS 或许可证绕过工具**：`LabConfig` 那五项关掉的是安装程序的硬件检查
  （TPM、Secure Boot、CPU、内存、存储），和授权无关，系统授权自行准备。

