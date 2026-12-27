Win10 LTSC 2021 老主板安装盘
build 19044 / Windows 10 企业版 LTSC / zh-CN / 微软的文件一个字节都没改
=================================================================

和那张 S2C SV09 盘的区别
  SV09（build 29716）要绕过安装程序的 TPM / Secure Boot / CPU 代次 / 内存 / 存储五项评估，
  所以 boot.wim、应答文件、镜像本身一共写了四处 LabConfig。
  19044 的安装程序没有这五项评估，LabConfig 在这个版本上不起任何作用，写了也只是让人误以为
  盘上做了手脚。所以这张盘的做法是：微软的 sources\install.wim 和 sources\boot.wim 原样搬过来，
  tools\stage-ltsc-media.sh 每次拷完都拿 SHA-256 和 ISO 逐字节对一遍，只在盘根加工具和应答文件。

  来源：SW_DVD9_WIN_ENT_LTSC_2021_64BIT_ChnSimp_MLF_X22-84402.ISO
        5,044,211,712 字节，本机算出的 SHA-256 记在仓库 work/ltsc-iso.sha256.txt
        （这是我们自己算的，请和你手上那份对一下，别把这段当成"和官方公布值一致"）

盘上有什么
  sources\install.wim    4,054,128,535 字节，整张镜像只有一个索引：Windows 10 企业版 LTSC（index 1）
  sources\boot.wim         708,906,988 字节
  autounattend.xml         只填语言 zh-CN、关掉动态更新、Compact 关死；分区仍然由你手动点，
                           不会自动格式化任何盘，也没有 LabConfig 那套东西
  cpucheck.exe             CPUID 读数：告诉你这台机器和这两张盘各自行不行（在 PE 的命令行里跑）
  winject.exe              离线注入工具，对已经落盘的 W:\Windows 直接可用（驱动、hive）
  legacy-install.cmd       完全不经过安装程序：dism 落盘 + 注驱动 + bcdboot + 写引导
  drivers\                 把你自己的 .inf 放这里

一、正常安装（K10 这类老板子走这条）
  1 BIOS 里选 USB-HDD 启动（FAT32 布局的盘 UEFI 也能起）
  2 出现安装界面先按 Shift+F10，敲 cpucheck.exe 看一眼判定，关掉窗口继续
  3 按"现在安装"走 → 选"自定义" → 自己点要装的那块盘
  4 19044 不会因为 CPU 太老、没有 TPM、内存只有 8GB 把你挡在门外

二、安装程序本身起不动
  Shift+F10，然后    legacy-install.cmd 0        0 换成你的盘号
  脚本会先 list disk / list volume，再让你把盘号重打一遍才动手。
  改用 UEFI + GPT：  legacy-install.cmd 0 UEFI

三、连 PE 都引导不了的机器（内存 2~3GB，或 U 盘引导直接卡住）
  boot.wim 解开约 4.3GB 是要占内存的，注册表改不动这件事。换一条不需要老机器引导 PE 的路：
    1 把 sources\install.wim 拷到任意一台能用的电脑上
    2 目标盘接硬盘盒，或者挂成那台机器的第二块盘
    3 管理员命令提示符：
        diskpart      select disk N → clean → convert mbr → create partition primary
                      → active → format quick fs=ntfs → assign letter=W
        dism /Apply-Image /ImageFile:install.wim /Index:1 /ApplyDir:W:\
        bcdboot W:\Windows /s W: /f BIOS
    4 盘装回老机器

四、驱动
  drivers\ 里的 .inf：legacy-install.cmd 会先 pnputil 加载进当前 PE（让老控制器能被看见），
  落盘后再 dism /Add-Driver 注进系统，首次开机不会卡在 INACCESSIBLE_BOOT_DEVICE。
  19044 的 inbox 驱动比 24H2 全：M5A97 这类板子的 AHCI、RTL8168 千兆网卡、RX 580 显示都自带。
  装完发现没网是无线网卡（RTL8852BE 之类）的事，不是装不上，进系统再补。

五、这张盘验证到哪一步了
  已经验证：拷完的 install.wim / boot.wim 与 ISO 逐字节相同（脚本自己算 SHA-256 对，对不上就中止）；
            19044 的引导链扫描结论见仓库 README 第七节和 work/evidence/19044-boot-chain.json ——
            winload 里那 6 处 SSE4.2 用法都在运行时探测之后，SSE4.1 一处没有，所以 K10 没有硬门槛。
  还没有验证：没在这块 华硕 M5A97 LE R2.0 / 羿龙 II X4 955 上真机引导过。
            要么上板子，要么用能屏蔽 CPUID 的虚拟机跑一次。静态扫描不等于真机能开。
  授权与激活：镜像是微软原版；许可、激活由使用者自己负责，这张盘里没有任何激活工具。
