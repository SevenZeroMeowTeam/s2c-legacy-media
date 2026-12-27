S2C SV09 老主板安装盘
build 29716.1001 / SV09 / zh-CN / Windows 11 IoT Enterprise
=================================================================

这张盘相对上游 ISO 改了四个地方
  1  sources\boot.wim          boot.wim 的两个索引都写入 Setup\LabConfig 五项绕过。
     媒体的 boot\BCD 只写了 ramdisk=[boot]\sources\boot.wim 而没有写索引，
     最终引导哪个索引不由我们决定，所以两个都补上。
  2  sources\install-custom*.swm 深度定制后的系统镜像（DISM /Split-Image 切的 3900MB 分卷）。
     镜像自己的 SYSTEM\Setup\LabConfig 也写了同样五项——第二阶段安装会从已落盘的
     系统里再读一次这些值，所以两处都要有。
  3  autounattend.xml          上游内容一字未改，只在 windowsPE 里加了 RunSynchronous：
     五条 reg add 把 LabConfig 写进正在运行的 PE 注册表。就算引导的是没改过的 boot.wim，
     安装程序也会自己把这几项检查关掉。
  4  legacy-install.cmd         直接落盘安装，完全不经过安装程序的硬件评估。

一、推荐路径：legacy-install.cmd（老主板）
  1 用这张盘启动。BIOS 里选 USB-HDD；FAT32 布局的盘 UEFI 也能起
  2 出现安装界面后按 Shift+F10（或“修复计算机 → 疑难解答 → 命令提示符”）
  3 输入 diskpart，然后 list disk，认清要装的是第几块盘，exit 退出
  4 输入    legacy-install.cmd 0        0 换成你的盘号
  5 按提示再打一遍盘号确认，剩下的它自己做：
      MBR 分区 → 应用镜像 → 注入 drivers\ 里的驱动 → bcdboot /f BIOS → bootsect 写引导
      盘上放的是分卷时，它自动加 /SWMFile 把 install-custom*.swm 当一个镜像读
  6 重启前拔掉 U 盘，不然又会从 U 盘启动

  装另一块盘        legacy-install.cmd 1
  改用 UEFI + GPT   legacy-install.cmd 0 UEFI
  指定镜像索引      legacy-install.cmd 0 BIOS 2

二、想走原来的“现在安装”流程
  直接装就行，TPM / Secure Boot / CPU / 内存 / 存储 五项检查已经被 LabConfig 关掉，
  而且 boot.wim 两个索引、autounattend、镜像本身一共四处都写了。
  上游应答文件的其余内容没动：不联网下载动态更新，Compact 关死，分区仍然由你手动选。

三、老主板的驱动
  drivers\ 目录里的 .inf 会先试着加载进当前 PE（让老控制器能被看见），
  落盘后再用 dism 注入到系统里，首次开机不会卡在 INACCESSIBLE_BOOT_DEVICE。
  下面这些 inbox 驱动从 Windows 11 24H2 起就被微软删掉了，这张镜像里确实也没有：
      msahci  viaide  viastor  cmdide  aliide  ultrastor  Si3114  Si3124  jmb38x
      aic78xx  symc8xx  adp8xxx  mpt3sas
  如果你的板子是这些控制器（老 VIA/Silicon Image/JMicron/SCSI 卡），必须先拿到厂商 inf 放进 drivers\。
  PE 本身看不到硬盘时，也是这个原因；把 inf 拷到 U 盘 drivers\ 里再重启进 PE。

四、PE 起不动的机器（内存小，或者 U 盘引导卡住）
  boot.wim 解开约 4.3GB 是要占内存的，2~3GB 内存的老机器经常停在 PE 阶段，
  这跟 LabConfig 无关，注册表改不动它。这种机器换一条路，全程不需要老机器引导 PE：
    1 把 install-custom.wim（或整组 install-custom*.swm）拷到任意一台能用的电脑上
    2 目标盘接硬盘盒，或者挂成那台机器的第二块盘
    3 管理员命令提示符里：
        diskpart      select disk N → clean → convert mbr → create partition primary
                      → active → format quick fs=ntfs → assign letter=W
        dism /Apply-Image /ImageFile:install-custom.wim /Index:1 /ApplyDir:W:\
        分卷写法：dism /Apply-Image /ImageFile:install-custom.swm
                     /SWMFile:"install-custom*.swm" /Index:1 /ApplyDir:W:\
        bcdboot W:\Windows /s W: /f BIOS
    4 盘装回老机器即可

五、已经在镜像里实测确认、不需要再动的项
  storahci iaStorAVC iastorv amdsata nvraid atapi pciide 全是 Start=0，引导阶段就加载
  PS/2(i8042prt)、USB UHCI/OHCI、USBSTOR 都在，老板子能用键盘和 U 盘
  DeviceGuard / HVCI 没有启用；SysMain WSearch DiagTrack luafv 已经是禁用
  HiberbootEnabled=0，ClearPageFileAtShutdown=0，WaitToKillServiceTimeout=2000（慢盘关机不卡）
  OOBE\BypassNRO=1：没有网卡驱动也能离线进桌面
  显卡没有 inbox 驱动时会用 Microsoft Basic Display（在 DriverStore 里），能用但无加速
  定制镜像里那五个 Rust 程序与上游 Release.json 的 SHA-256 逐个一致：
      Windows\explorer.exe                  fb6ce160bf1bb5b8...  Arke 外壳
      Windows\System32\Taskmgr.exe          faca76364c3e9d38...  Argus 任务管理器
      Windows\System32\rex-ext-host.exe     6920961c17012e83...
      Windows\SysWOW64\explorer.exe         a5ed54d169d8123a...
      Windows\SysWOW64\Taskmgr.exe          3d7da372a325a100...

六、产物与校验
  原始 ISO（上游发布）  05a42d59ff67f789d8deb937c1260c5625d4cae80969e6d5eb64a5f5ab7437e3
  install-custom.wim    5504045636 字节，LZX /Compress:maximum
                        索引 1，名称 S2C-SV09-legacy，展开 22152864648 字节
  install-custom.swm    3434963304 字节   （第一分卷）
  install-custom2.swm   2069084912 字节   （第二分卷）
  要重新分卷（FAT32 单文件上限 4 GB，3900 MB 一片留了余量）：
      dism /Split-Image /ImageFile:install-custom.wim /SWMFile:install-custom.swm /FileSize:3900
      分出来是 install-custom.swm、install-custom2.swm，legacy-install.cmd 会自动识别这一组
  boot\BCD 与 efi\ 引导链沿用上游，未改动
  sources\boot.wim        由 tools/patch-boot-pe1.sh 重建：索引 1 Microsoft Windows PE
                          (amd64)、索引 2 Microsoft Windows Setup (amd64)，两个都带五项绕过
  改注册表用的工具是 winject（本仓库 Rust 写的离线注入器，不挂载映像）：
      先把镜像解盘（或解到某个目录）再用它，例如 W:\ 是应用后的 Windows 所在盘：
      winject inject --root W:\ --plan plans\legacy-image.plan.tsv --report report.json
      winject verify --root W:\ --plan plans\legacy-image.plan.tsv
  S2C 自带的五个 Rust 程序和许可证镜像里本来就有，没有再叠加 plans\s2c-sv09.plan.tsv
  cpucheck.exe          U 盘根目录，231424 字节，SHA-256
                        caef96781e77740f2d33a1f3ba2b78d356a19adc459d9820fc3537a40effaf93
                        源码 tools\cpucheck，纯 CPUID 读取，不写任何东西
                        这一份用 -C target-feature=+crt-static 静态链接 CRT：这张 install.wim 的 System32
                        里没有 vcruntime140.dll（只有 vcruntime140_clr0400.dll 和 Edge 目录里的一份私有
                        副本），动态链接的产物在目标机上会以 STATUS_DLL_NOT_FOUND 起不来。静态链进来的
                        CRT 自带 AVX 版 memcpy/memset，105 条非基线编码全在这两个函数里，逐条反汇编加
                        链接图对名字确认它们是 cmp [rip+__isa_available] 门控的，K10 上走 SSE2 分支。
                        它按两种基座分别给结论：SV09/29716 的 Setup 要 SSE4.2，19044 那一代不要
  SHA-256（拷完可以用 winject hash 或 certutil -hashfile 比对，U 盘上的文件应当一模一样）：
      install-custom.wim    0013b693525fae6c392d66c5ffc4cc54c26170eb0a33afff623d124584e1e1ba
      install-custom.swm    f3bbfc9a1798b55d2a69e0a5f387f7b50207aef57c53f308cfcac1760e204b07
      install-custom2.swm   8ce2870877c0a0a905cef10928100cea43a1408b8766e0a6cfeb2bb642e3e5e4
      sources\boot.wim      5946e224055f017d0f419958e36fb20b99ffa624a57e57fcd6475ddda6962ea0

七、配置改不掉的硬件门槛（实话）
  这张 SV09/29716 盘：CPU 必须支持 CMPXCHG16B、LAHF/SAHF 和 POPCNT，缺一样内核直接起不来
  SSE4.2 也不只是安装程序的检查项。两个基座的启动链都逐条反汇编扫过，扫的是 boot.wim 索引 2
  （Windows Setup）里开机真正会跑到的那批文件。工具和原始数据都在构建仓库里、不在这张盘上：
  tools/isa-check.py，work/evidence/19044-boot-chain.txt 与 work/evidence/sv09-boot-chain.txt：
      19044  SSE4.2：ntoskrnl 0 条、ntdll 0 条、hal 0 条、win32kbase 0 条、winload 6 条
             （winload 那 6 条全落在 CPUID 探测函数三跳之内，是挑出来的分支，不是必走的路）
      29716  SSE4.2：ntoskrnl 26 条、ntdll 26 条、win32kbase 5 条 pcmpistri、winload 16 条、
             services 2 条；SSE4.1：ntoskrnl 11 条、ntdll 2 条、lsm 2 条
             19044 那 33 个文件里 SSE4.1 一条都没有
  缺 SSE4.2 的 CPU 在 29716 上不是"进不了图形会话"这么轻——内核和 ntdll 都在用它；微软从
  24H2（内部版本 26080 起）也把它和 POPCNT 一起列为运行要求。这是指令集层面的事，
  注册表、应答文件、LabConfig 都改不了
  而 19044 那一代的安装路径是干净的：ntfs / disk / partmgr / classpnp / storahci / ataport /
  usbport / usbstor / usbehci / usbhub / volmgr / fltmgr，加上 smss / csrss / wininit /
  services / lsm / svchost / wimgapi / kernelbase / bcrypt / hal，非基线编码一条都没有
  还有一句得说在前面，否则上面这些数字会被读反：isa-check 只看得到同一个模块内部的调用，
  微软的 SIMD 变体是跨模块挑的（19044 的 ntdll.dll 里一条 CPUID 都没有，特性位是内核写进
  KUSER_SHARED_DATA 的），所以"扫到非零"不等于"一定会执行"，"看着像被门控"也不等于证明过。
  真正的判据只有两条：实板启动，或在能屏蔽 CPUID 位的虚拟机里跑
  先在这台机器的 PE 命令行里跑一下 U 盘根目录的 cpucheck.exe，它直接读 CPUID：
      cpucheck.exe        看 SSE4.2 / POPCNT / CMPXCHG16B 各是什么状态，退出码 0 说的是
                        SV09/29716 那张镜像能不能起，不是这块 CPU 的总评
                        它分两种基座给结论：SV09/29716 的内核要 POPCNT、Setup 要 SSE4.2；
                        19044 那一代只要 x86-64 + NX + CMPXCHG16B + LAHF/SAHF。
                        SSE4.2、POPCNT、SSSE3 都不是 19044 的门槛——SSSE3 尤其要说清，
                        K10 没有它，但微软没把它列进 x64 的要求，它只决定"哪些成品二进制能跑"。
                        实测也是这个走向：19044 的 winload 有 SSSE3 38 条，其中 34 条长在
                        同时含 SHA-NI 56 条、AES-NI 155 条、PCLMULQDQ 10 条的那些硬件加密核函数里面，
                        剩下 4 条是一个只有四条 pshufb 的小函数，同样的四条在 ntoskrnl、ci.dll、
                        cng.sys 里各出现一次，只有 RIP 位移不同——同一个目标文件被打进了多个模块
                        那 4 条在 K10 上会不会被执行，扫不出来，按上面那句跨模块的说明算未证实
                        （上游 Arke/Argus 无条件执行 pshufb），所以我们的组件一律按
                        -C target-cpu=x86-64 重编并用 tools/isa-check.py 逐个判
                        羿龙 II X4 955 这种 K10 上你会看到：SV09 BOOTABLE / Setup FAIL /
                        19044 BOOTABLE，退出码 0，这很正常
  137 GB 以上的盘要求 BIOS 支持 LBA48（2003 年以后的板子都有）
  这是预览版镜像，上游 Release.json 写的有效期是 2027-11-01
  内存低于 4 GB 不要装，装上也用不了；2~3GB 请按上面第四节处理
  8GB 内存却只显示 3.9GB 可用：BIOS 里把 Memory Remap Feature 打开（华硕 M5A97 一类
  AMD 8 系主板默认关着），不开的话 4GB 以上的地址段用不到
