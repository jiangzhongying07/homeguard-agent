# HomeGuard 受控端（macOS 命令行版）

自用的远程守护受控端，适用于 **macOS**（Python 3 标准库，无第三方依赖）。
配合 HomeGuard 服务端与控制面板使用：运行后设备会出现在面板左侧「设备列表」，可以看屏幕、
开终端、传文件、看/杀进程、发弹窗、读写剪贴板、锁屏/关机。

> 仅用于管理自己负责的设备（如自己的孩子/家人的电脑）。

## 在 Mac 上运行（2 步）

打开「终端」Terminal，把下面整行粘进去回车：

```bash
curl -fsSL https://cdn.jsdelivr.net/gh/jiangzhongying07/homeguard-agent@main/agent_mac.py -o /tmp/hg_mac.py && python3 /tmp/hg_mac.py --host <你的服务器IP> --port 4443 --pin <证书PIN>
```

> `--host`、`--port`、`--pin` 请换成本人服务端的地址与证书指纹（由管理员给你的完整命令为准）。
> 备用下载地址（jsDelivr 不通时用）：`https://api.github.com/repos/jiangzhongying07/homeguard-agent/contents/agent_mac.py?ref=main`（curl 时加 `-H "Accept: application/vnd.github.raw"`），或浏览器打开仓库页面手动下载。

- 如果提示没有 python3：会弹窗让你装「命令行开发者工具」，点「安装」，装完再执行一次；
  或者先运行 `xcode-select --install`。
- 首次运行会自动：把脚本复制到 `~/Library/Application Support/WinHealth/`，并注册一个
  登录自启的 LaunchAgent（`~/Library/LaunchAgents/com.homeguard.agent.plist`），之后后台常驻、
  断线自动重连、重启开机自动上线。想只在前台跑一次可加 `--no-persist`。

## 一定要做的授权（否则截屏是黑的 / 键盘输入无效）

系统会弹窗提示，照做即可：

1. **屏幕录制**（看屏幕、截屏、实时推流必需）：
   系统设置 → 隐私与安全性 → 录屏与系统录音 → 把「终端 / Terminal」（或你运行 python3 的程序）勾上 →
   按提示退出并重新运行一次脚本。
2. **辅助功能**（远程键盘输入、弹窗/关机等 AppleScript 操作用，可选）：
   系统设置 → 隐私与安全性 → 辅助功能 → 勾上「终端」。

## 支持的功能

| 功能 | 说明 |
|---|---|
| 实时屏幕 / 单次截图 | 系统自带 `screencapture`，需「屏幕录制」权限 |
| 终端 | zsh 命令（`/bin/zsh -lc`），超时自动终止 |
| 文件 | 浏览（含隐藏文件）、上传、下载、重命名、删除、新建文件夹 |
| 进程 | 列表、结束进程 |
| 系统/控制 | 系统信息、弹窗消息、剪贴板读写、锁屏 / 重启 / 关机 / 注销、卸载并退出 |
| 键盘记录 | 不支持（macOS 系统限制） |
| 鼠标键盘操控 | 部分实验性支持（点击 / 输入文字 / 特殊键，需「辅助功能」权限；拖动、滚轮不支持） |
| 声音监听 / 摄像头 | macOS 版暂不支持 |

## 卸载

- 面板里选中这台 Mac → 系统 / 控制 → 「卸载并退出」；或
- 在 Mac 终端执行：
  ```bash
  launchctl unload ~/Library/LaunchAgents/com.homeguard.agent.plist 2>/dev/null
  rm -f ~/Library/LaunchAgents/com.homeguard.agent.plist
  rm -rf ~/Library/"Application Support"/WinHealth
  pkill -f agent_mac.py
  ```

## 命令行参数

```
python3 agent_mac.py --host <服务器IP> --port 4443 --pin <64位证书指纹> [--no-persist] [--name WinHealthSvc]
```

- `--host` 必填：HomeGuard 服务端地址（也支持环境变量 `HG_HOST` / `HG_PORT` / `HG_PIN`）
- `--pin`：服务端证书 SHA-256 指纹，连接时强制校验，留空则不校验
- 日志：`~/Library/Application Support/WinHealth/agent.log`
