把这台老机器需要的 .inf 驱动包放这里（连同它们的 .sys/.cat，整个解压出来）。

legacy-install.cmd 会在两个时机用掉这个目录：
  1 PE 启动阶段：pnputil 试着把驱动装进当前会话，让安装程序能看见挂在老控制器上的硬盘
  2 镜像落盘之后：dism /Add-Driver /Image:W:\ /Recurse /ForceUnsigned 注入到系统里，
     这样第一次开机不会停在 INACCESSIBLE_BOOT_DEVICE

需要的典型驱动：老主板并口/串口 IDE 控制器（VIA、Silicon Image、JMicron、Promise）、
板载 RAID（Intel RST 旧版、AMD RAID）、以及微软从 24H2 起删掉的网卡。
从主板厂商支持页下 Windows 10/11 x64 的驱动包，解压到本目录的子文件夹里即可。
