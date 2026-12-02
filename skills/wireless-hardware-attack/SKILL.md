---
name: wireless-hardware-attack
description: 目标含 WiFi/蓝牙/无线设备、IoT 或物理硬件时调用——无线侦察、WPA 攻击路径、蓝牙/BLE、固件提取与硬件接口测试的基本路径。
tags:
  cwe: [CWE-321, CWE-798, CWE-1188]
  attack: [T1465, T1557]
  class: [wireless, hardware, iot, firmware]
---

# 无线通信、IoT 固件与硬件接口安全评估方法论

## 1. 802.11 WiFi 协议安全评估矩阵

### 1.1 低噪侦察与网卡监听配置
- **开启监听模式（Monitor Mode）**：
  ```bash
  airmon-ng check kill
  airmon-ng start wlan0
  iw dev wlan0mon set channel 6
  ```
- **被动空口分析（无发射流量）**：
  ```bash
  airodump-ng --band abg -w recon_capture wlan0mon
  ```
  *重点采集指标*：BSSID、ESSID、信道（Channel）、加密套件（WPA2-PSK CCMP、WPA3-SAE、802.1X MGT）、WPS 开启状态。

### 1.2 无需解认证帧的 PMKID 捕获（Non-Deauth Attack）
传统 4 次握手包捕获需要发送 Deauth 帧打断合法客户端，极易触发无线入侵检测系统（WIDS）。**PMKID 攻击仅需与 AP 建立单次关联，完全不干扰客户端**：
1. **直接与 AP 关联捕获 RSN IE PMKID**：
   ```bash
   hcxdumptool -i wlan0mon -o pmkid_capture.pcapng --active_beacon --enable_status=1
   ```
2. **提取 Hashcat 格式**：
   ```bash
   hcxpcapngtool -o pmkid.22000 pmkid_capture.pcapng
   ```
3. **离线解密**：使用 Hashcat 模块 `22000`（WPA-PBKDF2-PMKID+EAPOL）。

### 1.3 WPA3 过渡模式（Transition Mode）降级
- 若 AP 配置为 WPA2/WPA3 混合过渡模式，在认证协商中伪造仅支持 WPA2 的客户端 Capabilities，诱导 AP 回退至 WPA2-PSK 握手，规避 WPA3 Dragonfly 握手保护。

### 1.4 企业级 802.1X (EAP-PEAP / MSCHAPv2) 评估
- **流氓 AP 凭据捕获（Rogue AP）**：
  - 在受控物理测试环境下使用 `hostapd-mana` 搭建克隆 AP（同名 ESSID + 无证书校验）。
  - 诱导测试终端发起 EAP 认证，捕获 MSCHAPv2 Challenge / Response 握手对。
  - 使用 Hashcat 模块 `5500` 离线破解域账号明文口令或哈希。

---

## 2. 蓝牙与低功耗蓝牙（BLE）深度测试

### 2.1 BLE GATT 协议栈探测与枚举
1. **设备发现与 MAC 获取**：
   ```bash
   bluetoothctl
   [bluetooth]# scan le
   [bluetooth]# devices
   ```
2. **GATT 服务与特征值遍历**：
   ```bash
   gatttool -b <TARGET_MAC> -I
   [TARGET_MAC][LE]> connect
   [TARGET_MAC][LE]> primary
   [TARGET_MAC][LE]> characteristics
   [TARGET_MAC][LE]> char-desc
   ```
3. **特征值读写与权限模糊测试**：
   - 读取敏感信息：`char-read-hnd <HANDLE>`（寻找未加密的设备序列号、凭据或配置）。
   - 越权写入控制：`char-write-req -a <HANDLE> -n <HEX_PAYLOAD>`。
   - 监听通知流：`char-write-req -a <CCC_HANDLE> -n 0100`（向 Client Characteristic Configuration Descriptor 写入 0x0001 开启订阅）。

### 2.2 BLE 中间人与重放分析
- 使用 `gattacker` 或双蓝牙适配器构建 BLE MITM 代理，劫持移动端 App 与 IoT 硬件之间的配对与加密握手，分析协议是否存在缺乏 Nonce 的重放攻击（Replay Attack）。

---

## 3. IoT 固件提取与逆向分析流水线

### 3.1 固件获取途径
- **网络层拦截**：分析移动端 App 或设备的 OTA 升级接口（抓包获取固件下载 URL 与升级签名包）。
- **物理 Flash 芯片直读**：通过 SOP8 / SOP16 烧录夹连接 SPI Flash 芯片，使用硬件编程器读取全量镜像：
  ```bash
  flashrom -p ch341a_spi -r firmware_dump.bin
  ```

### 3.2 固件解包与文件系统还原
1. **自动化签名与文件系统拆解**：
   ```bash
   binwalk -Me --run-as=root firmware_dump.bin
   ```
2. **非标压缩与特殊文件系统处理**：
   - 非标 SquashFS：使用 `sasquatch` 或 `unsquashfs_all.sh` 暴力尝试压缩字典。
   - JFFS2 / UBIFS：使用 `ubireader_extract_images` 和 `jefferson` 提取镜像文件。

### 3.3 固件根文件系统（Rootfs）白盒审计
- **凭据与硬编码密钥挖掘**：
  - 检查 `/etc/shadow`、`/etc/passwd`（寻找默认 root 密码或未加盐 MD5 哈希）。
  - 寻找硬编码非对称密钥：`find . -name "*.pem" -o -name "*.key" -o -name "*.crt"`。
  - 寻找未关闭的调试后门：Telnetd、Dropbear 启动脚本（`/etc/init.d/rcS`）。
- **Web 服务与 CGI 二进制逆向**：
  - 对 `/www`、`/usr/sbin/httpd`、`*.cgi` 二进制文件使用 Ghidra / IDA 逆向：
    - 检查 `system()`、`popen()`、`execve()` 是否直接拼接未校验的 HTTP Query/POST 参数（命令注入）。
    - 检查 `strcpy()`、`sprintf()` 拷贝超长字符串时是否存在栈溢出。

### 3.4 用户态与系统态虚拟仿真（Emulation）
- **单程序仿真（QEMU User-Mode）**：
  ```bash
  cp $(which qemu-arm-static) ./squashfs-root/
  sudo chroot ./squashfs-root ./qemu-arm-static /usr/sbin/httpd -f /etc/httpd.conf
  ```
- **系统级全仿真（Firmadyne / FirmAE）**：
  - 模拟完整内核与网络接口，挂载并自动化探测前端 Web 漏洞。

---

## 4. 物理硬件调试接口测试（Hardware Bus Debugging）

### 4.1 UART 串口引脚定位与 Shell 获取
1. **引脚识别逻辑（万用表测定）**：
   - **GND**：与电路板大面积地铜皮或 USB 外壳导通（蜂鸣档电阻为 0）。
   - **VCC**：设备上电时维持稳定的 3.3V 或 5.0V 直流电压（**调试线严禁连接 VCC，避免烧毁转接器**）。
   - **TX (发送端)**：设备启动时有高速电压跳变（在 1.8V~3.3V 之间剧烈抖动）。
   - **RX (接收端)**：通常处于高阻态或稳定 3.3V 待命。
2. **波特率自适应与连接**：
   ```bash
   python3 baudrate.py /dev/ttyUSB0
   picocom -b 115200 /dev/ttyUSB0
   ```
3. **U-Boot 环境变量逃逸**：
   - 在上电瞬间狂按按键（空格、回车、Esc）中断自动引导，进入 `U-Boot` 终端：
     ```text
     => printenv
     => setenv bootargs console=ttyS0,115200 root=/dev/mtdblock2 init=/bin/sh
     => boot
     ```
   - 绕过系统登录密码，直接获取硬件 Root Shell。

### 4.2 JTAG / SWD 调试接口探测
- 使用 JTAGulator 或 JTAGenum 脚本进行引脚穷举扫描，识别 TDI、TDO、TCK、TMS。
- 使用 OpenOCD 挂载目标 MCU，通过 GDB 附加调试（`target remote :3333`），读取内部 SRAM 与 Flash 固件。

---

## 5. 安全合规与测试红线

1. **射频物理屏蔽要求**：
   - 无线 802.1X 流氓 AP 与高功率射频测试必须在**法拉第笼（Faraday Cage）或屏蔽房**内部进行，严禁测试信号泄露至公共区域。
2. **严禁破坏性空口泛洪**：
   - 严禁对未授权生产 AP 发起 Deauth 泛洪攻击或 Beacon 洪水攻击。
3. **硬件不可逆破坏防范**：
   - 物理芯片测试前务必确认供电电平（1.8V / 3.3V / 5V），禁止错误过压击穿芯片。
   - 对 Flash 芯片写入修改前，必须先生成至少 2 份完全一致的校验完整备份（MD5 匹配）。
