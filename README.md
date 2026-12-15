# HomeGuard 受控端（Windows + macOS）

自用的远程守护受控端，配合 HomeGuard 服务端与控制面板使用：运行后设备会出现在面板左侧「设备列表」，
之后可以远程看屏幕、开终端、传文件、看/杀进程、发弹窗、读写剪贴板、锁屏/关机等。

> 仅用于管理自己负责的设备（如自己的孩子 / 家人的电脑）。

## ⚠️ 免责声明与合规使用条款（请先阅读）

- **用途限定**：本项目仅供个人**学习、研究与技术交流**，以及对自己拥有所有权或合法管理权（如本人、未成年子女等家庭成员）的设备进行远程管理使用。
- **严禁用于非法用途**：不得用于任何未经设备所有者明确授权的电脑、手机、服务器（包括但不限于他人设备、公共设备、单位设备），不得用于非法监控、偷窥、窃取数据、侵犯个人隐私、破坏计算机信息系统、网络攻击或其他任何违法违规行为。
- **法律责任自负**：使用者应自行遵守所在国家或地区的法律法规（如《中华人民共和国网络安全法》《数据安全法》《个人信息保护法》《计算机信息系统安全保护条例》等）以及 GitHub 服务条款。因下载、安装、使用本仓库任何内容而产生的一切后果与法律责任，均由使用者自行承担，项目作者不承担任何责任。
- **无担保**：本项目按“现状”（AS IS）提供，不附带任何明示或暗示的担保；作者不对功能的可用性、安全性、适用性负责，也不构成对任何使用行为的授权或合法性背书。
- **非授权请勿使用**：如果你不是目标设备的合法所有者/管理者，或未取得设备所有者的明确同意，请立即停止使用并删除相关内容。
- **侵权处理**：如认为本仓库内容侵犯了你的合法权益，请通过 GitHub Issue 联系作者，我们会及时处理（删除 / 下架）。
- **继续下载、安装或使用本项目，即表示你已阅读、理解并同意以上全部条款。**

## 仓库内容

| 文件 | 平台 | 说明 |
|---|---|---|
| **[WinHealthSvc.exe](https://github.com/jiangzhongying07/homeguard-agent/releases/latest/download/WinHealthSvc.exe)** | **Windows 10/11 x64** | 受控端程序（约 74 MB，已内置服务器地址与证书指纹）。见右侧 **Releases** 下载 |
| **[HomeGuardAgent-mac.zip](https://github.com/jiangzhongying07/homeguard-agent/releases/latest/download/HomeGuardAgent-mac.zip)** | **macOS** | 双击版受控端 `HomeGuardAgent.app`（已内置服务器地址与证书 PIN，解压双击即可） |
| `agent_mac.py` | **macOS**（Python 3 标准库） | 命令行版受控端源码，无第三方依赖（不含服务器地址，运行需传 `--host/--pin`） |

> 两种受控端用的是同一个服务端、同一个控制面板：Windows 设备显示版本 `1.0.0`，Mac 设备显示 `1.0.0-mac`。

### 控制延迟提示

- 桌面控制台 `HomeGuardConsole.exe` 默认直连服务器 8443 端口（自签证书已自动忽略），延迟明显低于经 Cloudflare 域名访问；**服务器地址只保存在使用者本机的控制台配置与安装说明里，不在公开仓库写明**。
- 网页面板 / 下载镜像：见上面域名链接（走 Cloudflare 隧道，国内延迟会高一些，适合浏览器访问与下载）。
- 实时屏幕的 Mac 推流默认压到 1024 宽 / JPEG 质量随「画质」档位变化，帧接口带 `seq` 去重（画面没变时返回 204，不重复传整帧）。

### 国内网络打不开 GitHub 怎么办

同一套受控端文件也放在面板域名的**下载镜像**里（在同一个 VPS 上、走已有的 Cloudflare 隧道，不依赖 GitHub，国内网络可直接打开）：

- **下载页**：<https://sjk.20082020.xyz/dl/>
- Windows：<https://sjk.20082020.xyz/dl/WinHealthSvc.exe>
- macOS：<https://sjk.20082020.xyz/dl/HomeGuardAgent-mac.zip> ・ <https://sjk.20082020.xyz/dl/agent_mac.py>
- 说明文档：<https://sjk.20082020.xyz/dl/%E5%AE%89%E8%A3%85%E4%B8%8E%E4%BD%BF%E7%94%A8%E8%AF%B4%E6%98%8E.md>

macOS 命令行方式也可以直接从镜像下载：

```bash
curl -fsSL https://sjk.20082020.xyz/dl/agent_mac.py -o /tmp/hg_mac.py && python3 /tmp/hg_mac.py --host <你的服务器IP> --port 4443 --pin <证书PIN>
```

---

## 一、Windows 系统

### 安装（3 步）

1. **下载**：打开右侧 [Releases](https://github.com/jiangzhongying07/homeguard-agent/releases/latest)，下载 `WinHealthSvc.exe`（约 74 MB）。
2. **运行**：双击 `WinHealthSvc.exe`。
   - Windows 可能弹 `SmartScreen`「Windows 已保护你的电脑」→ 点 **更多信息 → 仍要运行**。
   - 若被杀毒软件拦截：Windows 安全中心 → 病毒和威胁防护 → 管理设置 → 排除项 → 添加文件夹
     `%LOCALAPPDATA%\WinHealth`（或把 exe 加白）。
3. **上线**：程序没有窗口、没有托盘图标（属正常），几秒内出现在面板「设备列表」里（绿色 ● 在线）。

首次运行会自动完成持久化（开机自启）：

- 复制自身到 `%LOCALAPPDATA%\WinHealth\WinHealthSvc.exe`
- 注册表自启：`HKCU\Software\Microsoft\Windows\CurrentVersion\Run` → `WinHealthSvc`
- 自启只用注册表 Run 键（不再创建计划任务：Defender 会把 `schtasks /Create /SC ONLOGON` 启发式误报为 `Trojan:Win32/Commando.C!ml` 并删除该任务）

之后每次开机自动上线；断网恢复、服务器重启都会自己重连，不用管它。同一台电脑只允许一个实例。

### Windows 版本支持的功能

| 功能 | 说明 |
|---|---|
| 实时屏幕 + **鼠标键盘操控** | 推流画面（0.5~3 秒间隔）；勾选「🖱 鼠标键盘操控」后，左键点击/双击/右键/拖动/滚轮直接操作对方桌面，可输入中文和发送 Enter/退格/方向键/Ctrl+A/C/V/Z；未勾选时滚轮缩放画面、双击 100%/200%、拖动平移 |
| 终端 | cmd / PowerShell 远程命令，`cd` 跨命令保持目录，超时自动终止 |
| 键盘记录 | 记录按键（英文/数字/符号 + 窗口标题，中文输入法汉字不记录） |
| **声音监听** | 「▶ 开始实时监听」边录边听对方电脑的声音（系统回环 / 麦克风，带声波图、音量条、边听边录）；也可录 5~30 秒 WAV |
| **摄像头** | 拍照 / 每 2 秒连拍 / 录制视频（webm 或 mp4） |
| 文件 | 浏览磁盘/目录、上传、下载、新建文件夹、重命名、删除 |
| 进程 | 进程列表、结束进程 |
| 系统 / 控制 | 系统信息、弹窗消息、锁屏 / 关机 / 重启 / 注销、剪贴板读写、持久化状态、备注 |

### Windows 卸载

- **远程卸载（推荐）**：面板里选中该设备 → 「系统 / 控制」→ 点 **「卸载并退出」** →
  自动删注册表启动项，并延迟删除程序副本（含正在运行的 exe），设备随即离线。
- **本机手动卸载**：在目标电脑的 PowerShell 里粘贴这一行（或任务管理器先结束 `WinHealthSvc.exe`）：

```powershell
taskkill /F /IM WinHealthSvc.exe; Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name WinHealthSvc -ErrorAction SilentlyContinue; Remove-Item -Recurse -Force "$env:LOCALAPPDATA\WinHealth" -ErrorAction SilentlyContinue
```

- 数据/日志位置：`%LOCALAPPDATA%\WinHealth\`（`agent.log`、`keylog.txt`）

---

## 二、macOS 系统

### 方式 A：双击 HomeGuardAgent.app（推荐）

从 [Releases](https://github.com/jiangzhongying07/homeguard-agent/releases/latest) 下载 `HomeGuardAgent-mac.zip`（或从镜像 <https://sjk.20082020.xyz/dl/>）→ 拷进 Mac 解压得到 **`HomeGuardAgent.app`** → 双击即可（已内置服务器地址与证书 PIN，无需敲命令）。

1. 首次双击若提示「无法打开，因为无法验证开发者」：**右键点 app → 打开 → 打开**；
   或终端执行：`xattr -dr com.apple.quarantine /Applications/HomeGuardAgent.app`
2. 若弹「需要安装命令行开发者工具」（macOS 自带的 Python 3）：点「好」，等安装完成后**再双击一次** app。
3. 几秒后面板出现 `1.0.0-mac` 设备。**必须手动给「Python」两个权限，否则看不到屏幕 / 操控无效**（这两个列表默认是空的，macOS 不会自己弹窗，各授权一次后永久生效、之后操控不会再弹任何提示）：
   - **录屏与系统录音**（看屏幕/截图/推流）：系统设置 → 隐私与安全性 → 录屏与系统录音 → 点左下角 **+**（输 Mac 开机密码，点「修改设置」）→ 按 `⌘⇧G` 粘贴下面路径回车 → 选中 **Python**（小火箭图标）→ 点「打开」，确认开关为蓝色：
     ```
     /Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app
     ```
   - **辅助功能**（远程控制鼠标/键盘）：系统设置 → 隐私与安全性 → 辅助功能 → 列表里若已有 **Python** 直接把开关打开（输开机密码）；没有就同样用 **+** 和上面的路径添加，再打开开关。
   - **麦克风（可选，只有选「麦克风（环境声音）」当声音来源时才需要）**：首次使用时 Mac 会弹窗 **“HGMacAudio” 想访问麦克风 → 点「允许」**；之后可在 系统设置 → 隐私与安全性 → 麦克风 里切换 **HGMacAudio（HomeGuard 音频）** 的开关（Python 不在麦克风列表里是正常的——Apple 的 Python.app 无麦克风用途说明，系统不会给它弹窗；麦克风由受控端自动生成的带用途说明的小助手 `HGMacAudio.app` 采集）。监听「电脑正在播放的声音（扬声器回环）」用「录屏与系统录音」权限（ScreenCaptureKit），**不用**麦克风授权。
   - **完全磁盘访问权限（可选，文件页要进入/下载 桌面、文稿、下载 文件夹时必须）**：系统设置 → 隐私与安全性 → 完全磁盘访问权限 → 点 +（输开机密码）→ 用 `⌘⇧G` 添加同一个 `Python.app` → 打开开关 → 重启受控端。没开时这三个目录会报「没有权限读取」。
   - **输入监控 / 键盘记录（可选，用键盘记录时）**：系统设置 → 隐私与安全性 → 输入监控（以及辅助功能）里打开 Python → 重启受控端。键盘记录用 CGEventTap 记录英文/数字/符号与 `<回车>/<退格>/<Tab>/<方向键>` 标记，中文输入法汉字不记录。
   - 重启受控端：终端执行 `launchctl kickstart -k gui/$(id -u)/com.homeguard.agent`，或再双击一次 app。
   - 声音采集：系统声音由内嵌 Swift 库在 Python 进程内用 ScreenCaptureKit 采集；麦克风由 `HGMacAudio.app`（AVAudioEngine）采集。两者**首次使用都会自动 swiftc 编译几秒**（命令行开发者工具自带，不必另装）。
4. 自动安装 LaunchAgent 开机自启：`~/Library/LaunchAgents/com.homeguard.agent.plist`
   （新版以 `Python.app/Contents/MacOS/Python` 启动器运行，macOS 才会把权限记在「Python」名下）。

### 方式 B：命令行运行（`agent_mac.py`）

打开「终端」Terminal，把下面整行粘进去回车：

```bash
curl -fsSL https://cdn.jsdelivr.net/gh/jiangzhongying07/homeguard-agent@main/agent_mac.py -o /tmp/hg_mac.py && python3 /tmp/hg_mac.py --host <你的服务器IP> --port 4443 --pin <证书PIN>
```

> `--host`、`--port`、`--pin` 请换成本人服务端的地址与证书指纹（由管理员给你的完整命令为准）。
> 备用下载地址（jsDelivr 不通时用）：`https://api.github.com/repos/jiangzhongying07/homeguard-agent/contents/agent_mac.py?ref=main`
> （curl 时加 `-H "Accept: application/vnd.github.raw"`），或浏览器打开仓库页面手动下载。

- 如果提示没有 python3：会弹窗让你装「命令行开发者工具」，点「安装」，装完再执行一次；或者先运行 `xcode-select --install`。
- 首次运行会自动：把脚本复制到 `~/Library/Application Support/WinHealth/`，并注册一个登录自启的 LaunchAgent
  （`~/Library/LaunchAgents/com.homeguard.agent.plist`，直接用 `Python.app` 启动器运行），之后后台常驻、断线自动重连、重启开机自动上线。
  想只在前台跑一次可加 `--no-persist`。
- 首次截屏若返回 `could not create image from display` 或操控报没有「辅助功能」权限，照上面方式 A 第 3 步把 `Python.app` 加进「录屏与系统录音」和「辅助功能」两个列表并打开开关即可。

### macOS 版本支持的功能

| 功能 | 说明 |
|---|---|
| 实时屏幕 / 单次截图 | 系统自带 `screencapture` + `sips` 按面板「画质」档位与宽度压缩（默认 1024 宽，降低延迟），需「屏幕录制」权限 |
| **鼠标键盘操控** | 用 CoreGraphics `CGEvent` 直接发事件（不经过访达/System Events，不会弹「Python 想要控制访达」提示）：移动、左/右/中键单击、双击、按下-拖动-松开、滚轮、发送任意文字（含中文）、方向键/回车/Esc/Tab/功能键与组合键；面板上的 Ctrl+* 在 Mac 上按 ⌘ 处理；需「辅助功能」权限（授权一次即可） |
| **声音监听 / 录音** | 「电脑正在播放的声音（扬声器回环）」：用 ScreenCaptureKit 在受控端 Python 进程内采集系统声音（与看屏幕共用「录屏与系统录音」权限，无需麦克风授权）；「麦克风（环境声音）」：由带 NSMicrophoneUsageDescription 的 `HGMacAudio.app` 用 AVAudioEngine 采集默认麦克风，首次弹窗「HGMacAudio 想访问麦克风」点允许（在 麦克风 列表里是 HGMacAudio/HomeGuard 音频，不是 Python）。支持「录音并监听」（返回 16 kHz 单声道 WAV）和「开始实时监听」（500 ms 一块流式推送，带声波图/音量条/边听边录）。首次使用会自动 swiftc 编译内嵌的 Swift 音频库，约几秒 |
| 终端 | zsh 命令（`/bin/zsh -lc`），超时自动终止 |
| 文件 | 浏览（含隐藏文件）、上传、下载、重命名、删除、新建文件夹；**文件夹可「打包下载」**（macOS 用 `ditto`、Windows 用内置 zip，打成 zip 保留顶层目录/子目录/隐藏文件）；下载走 `Content-Disposition`，面板显示进度/完成提示，不再跳走或无反馈 |
| 进程 | 列表、结束进程 |
| 系统/控制 | 系统信息、弹窗消息、剪贴板读写（与 Windows 互通）、锁屏 / 重启 / 关机 / 注销、卸载并退出 |
| **键盘记录** | 已支持：Swift 库内 CGEventTap 全局监听（追加写 `~/Library/Application Support/WinHealth/keylog.txt`，面板「键盘记录」页读取/清空）；需给 Python 授权「输入监控/辅助功能」；中文输入法汉字不记录 |
| 摄像头 | 暂不支持（当前测试机为无摄像头的 Mac 虚拟机；等真机有摄像头后再加；面板点「录制视频」会先试拍一帧，失败直接提示，不会假录制） |

### 更新记录

- **v1.0.1**（当前）：新增 macOS 键盘记录（CGEventTap）与 Windows/macOS 文件夹「打包下载」（ditto/Python zip）；修复文件下载无反馈与跳转（面板进度/完成提示）、键盘记录清空 404、权限提示；macOS 远程鼠标键盘改用 CoreGraphics `CGEvent`（支持移动、中键、拖动、滚轮、中文输入、组合键，不再弹自动化授权提示）；macOS 截屏与实时推流按面板画质和宽度用 `sips` 压缩（约 570 KB → 100~150 KB/帧）；帧接口 `seq` 去重；LaunchAgent 改为经 `Python.app` 启动器运行以正确归属 TCC 权限；桌面控制台改为默认直连服务器 8443 端口（自签证书已自动忽略）并改成原生窗口程序；**macOS 新增声音监听/录音（内嵌 Swift 库 + ScreenCaptureKit/AVAudioEngine，首次使用自动编译）**；面板新增实时屏幕录屏（含鼠标操作标记/时间水印）并修掉摄像头不可用时的假录制。
- **v1.0.0**：Windows 受控端 exe + macOS 脚本首版。

### macOS 卸载

- 面板里选中这台 Mac → 系统 / 控制 → 「卸载并退出」；或
- 在 Mac 终端执行：

```bash
launchctl unload ~/Library/LaunchAgents/com.homeguard.agent.plist 2>/dev/null
rm -f ~/Library/LaunchAgents/com.homeguard.agent.plist
rm -rf ~/Library/"Application Support"/WinHealth
pkill -f agent_mac.py
```

### macOS 命令行参数

```
python3 agent_mac.py --host <服务器IP> --port 4443 --pin <64位证书指纹> [--no-persist] [--name WinHealthSvc]
```

- `--host` 必填：HomeGuard 服务端地址（也支持环境变量 `HG_HOST` / `HG_PORT` / `HG_PIN`）
- `--pin`：服务端证书 SHA-256 指纹，连接时强制校验，留空则不校验
- 日志：`~/Library/Application Support/WinHealth/agent.log`
