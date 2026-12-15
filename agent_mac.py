#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HomeGuard 受控端 —— macOS 命令行版（纯 Python 标准库，Python 3.8+）。

在你的 Mac 上运行（把地址/指纹换成自己的）：
    python3 agent_mac.py --host <服务器IP> --port 4443 --pin <证书PIN>

可选参数：
    --no-persist   只在前台运行，不安装开机自启（LaunchAgent）
    --name 名称    设备上显示的程序名（默认 WinHealthSvc）

它连接 HomeGuard 服务端（TLS + 证书指纹固定），之后可以在网页面板里
看屏幕、截屏、开终端（zsh）、传文件、看/杀进程、发弹窗、读写剪贴板、锁屏/关机。
首次截屏时 macOS 会弹出「屏幕录制」授权提示，请在 系统设置 → 隐私与安全性 →
录屏与系统录音 里勾选「终端」(Terminal)，然后重新运行本脚本。
"""
import argparse
import base64
import hashlib
import hmac
import json
import logging
import logging.handlers
import os
import platform
import plistlib
import re
import shlex
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

VERSION = "1.0.0-mac"
AGENT_LABEL = "com.homeguard.agent"
CFG = {"host": "", "port": 4443, "pin": "", "name": "WinHealthSvc"}

log = logging.getLogger("agent")


# ---------------------------------------------------------------------------
# paths / logging / ids
# ---------------------------------------------------------------------------
def data_dir():
    d = os.path.join(os.path.expanduser("~/Library/Application Support"), "WinHealth")
    os.makedirs(d, exist_ok=True)
    return d


def target_script():
    return os.path.join(data_dir(), "agent_mac.py")


def plist_path():
    return os.path.expanduser("~/Library/LaunchAgents/%s.plist" % AGENT_LABEL)


def setup_logging():
    try:
        h = logging.handlers.RotatingFileHandler(os.path.join(data_dir(), "agent.log"),
                                                 maxBytes=512 * 1024, backupCount=2, encoding="utf-8")
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        root = logging.getLogger()
        root.setLevel(logging.INFO)
        root.addHandler(h)
    except Exception:
        pass


def machine_id():
    ser = ""
    try:
        out = subprocess.run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
                             capture_output=True, timeout=5).stdout.decode("utf-8", "replace")
        m = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', out)
        if m:
            ser = m.group(1)
    except Exception:
        pass
    if not ser:
        ser = "%012x" % uuid.getnode()
    return hashlib.sha1(("%s|%s" % (ser, platform.node())).encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# tiny helpers
# ---------------------------------------------------------------------------
def run_cmd(argv, timeout=15, input_data=None):
    try:
        p = subprocess.run(argv, capture_output=True, timeout=timeout, input=input_data)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, b"", ("not found: %s" % argv[0]).encode()
    except subprocess.TimeoutExpired:
        return 124, b"", b"timeout"


def jpeg_size(data):
    i, n = 2, len(data)
    while i < n - 9:
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            h, w = struct.unpack(">HH", data[i + 5:i + 9])
            return w, h
        if marker == 0xD8 or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        if i + 4 > n:
            break
        seg = struct.unpack(">H", data[i + 2:i + 4])[0]
        i += 2 + seg
    return 0, 0


def capture_jpeg():
    """Screenshot via macOS built-in `screencapture` (needs Screen Recording permission)."""
    tmp = os.path.join(tempfile.gettempdir(), "hg_shot_%d.jpg" % int(time.time() * 1000))
    try:
        rc, _out, err = run_cmd(["/usr/sbin/screencapture", "-x", "-t", "jpg", tmp], timeout=10)
        if rc != 0 or not os.path.exists(tmp):
            raise RuntimeError("截屏失败（请到 系统设置→隐私与安全性→录屏与系统录音 里勾选「终端」，然后重新运行）: %s"
                               % err.decode("utf-8", "replace")[:120])
        with open(tmp, "rb") as f:
            data = f.read()
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass
    if not data:
        raise RuntimeError("截屏结果为空（屏幕录制权限可能尚未生效，请重新打开终端再试）")
    w, h = jpeg_size(data)
    return data, w, h


def screen_bounds():
    """(width, height) of the main display in points."""
    try:
        rc, out, _ = run_cmd(["osascript", "-e", "tell application \"Finder\" to get bounds of window of desktop"], 5)
        if rc == 0:
            parts = [int(float(x.strip())) for x in out.decode().strip().split(",")]
            if len(parts) == 4:
                return parts[2] - parts[0], parts[3] - parts[1]
    except Exception:
        pass
    try:
        rc, out, _ = run_cmd(["system_profiler", "SPDisplaysDataType"], 8)
        m = re.search(r"Resolution:\s*(\d+)\s*x\s*(\d+)", out.decode("utf-8", "replace"))
        if m:
            return int(m.group(1)), int(m.group(2))
    except Exception:
        pass
    return 1440, 900


def osa(script, timeout=8):
    rc, out, err = run_cmd(["osascript", "-e", script], timeout=timeout)
    if rc != 0:
        raise RuntimeError("osascript 失败（可能缺少「辅助功能」权限）: %s" % err.decode("utf-8", "replace")[:160])
    return out.decode("utf-8", "replace").strip()


def decode(b):
    return (b or b"").decode("utf-8", "replace")


# ---------------------------------------------------------------------------
# screen stream (push JPEG frames to server as event/screen)
# ---------------------------------------------------------------------------
class ScreenStream:
    def __init__(self, agent):
        self.agent = agent
        self._lock = threading.Lock()
        self._evt = None
        self.seq = 0

    def start(self, interval_ms=1000, quality=60, max_width=1280):
        self.stop()
        evt = threading.Event()
        with self._lock:
            self._evt = evt
            threading.Thread(target=self._loop, args=(evt, max(500, int(interval_ms))), daemon=True,
                             name="screen-stream").start()

    def stop(self):
        with self._lock:
            if self._evt is not None:
                self._evt.set()
            self._evt = None

    def _loop(self, evt, interval_ms):
        while not evt.is_set():
            t0 = time.time()
            try:
                jpg, w, h = capture_jpeg()
                self.seq += 1
                self.agent.send({"type": "event", "event": "screen", "seq": self.seq,
                                 "ts": int(time.time() * 1000), "w": w, "h": h,
                                 "data": base64.b64encode(jpg).decode("ascii")})
            except Exception as e:
                if not self.agent.alive:
                    break
                try:
                    self.agent.send({"type": "event", "event": "screen_error", "error": str(e)})
                except Exception:
                    break
                evt.wait(2.0)
                continue
            evt.wait(max(0.05, (interval_ms - (time.time() - t0) * 1000) / 1000.0))


# ---------------------------------------------------------------------------
# command handlers
# ---------------------------------------------------------------------------
def cmd_ping(agent, args):
    return {"pong": True, "ts": int(time.time() * 1000)}


def cmd_sysinfo(agent, args):
    total_mb = 0
    try:
        rc, out, _ = run_cmd(["sysctl", "-n", "hw.memsize"], 5)
        total_mb = int(out.decode().strip()) // (1024 * 1024)
    except Exception:
        pass
    ver = platform.mac_ver()[0] or platform.release()
    return {
        "agent_id": agent.agent_id, "version": VERSION,
        "hostname": socket.gethostname(), "username": os.environ.get("USER") or os.path.basename(os.path.expanduser("~")),
        "userdomain": "", "os": "macOS " + ver, "winver": ver, "arch": platform.machine(),
        "python": platform.python_version(), "cpu_count": os.cpu_count() or 0,
        "mem_total_mb": total_mb, "mem_avail_mb": 0, "uptime_s": 0, "boot_time": 0,
        "local_time": time.strftime("%Y-%m-%d %H:%M:%S"), "ips": [],
        "admin": (os.geteuid() == 0) if hasattr(os, "geteuid") else False,
        "exe": os.path.abspath(__file__), "target_exe": target_script(),
        "data_dir": data_dir(), "cwd": os.path.expanduser("~"), "pid": os.getpid(), "platform": "mac",
    }


def cmd_shell(agent, args):
    command = str(args.get("command") or "")
    timeout = min(float(args.get("timeout") or 30), 300.0)
    if not command.strip():
        return {"stdout": "", "stderr": "", "code": 0, "ms": 0, "cwd": os.path.expanduser("~")}
    t0 = time.time()
    p = subprocess.Popen(["/bin/zsh", "-lc", command], cwd=os.path.expanduser("~"),
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                         start_new_session=True)
    try:
        out, err = p.communicate(timeout=timeout)
        code = p.returncode
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(p.pid), signal.SIGKILL)
        except Exception:
            pass
        try:
            out, err = p.communicate(timeout=5)
        except Exception:
            out, err = b"", b""
        err = (err or b"") + ("\n[命令超时 %ss，已终止]" % int(timeout)).encode("utf-8")
        code = -1
    return {"stdout": decode(out)[-300000:], "stderr": decode(err)[-300000:], "code": code,
            "ms": int((time.time() - t0) * 1000), "cwd": os.path.expanduser("~")}


def cmd_screenshot(agent, args):
    t0 = time.time()
    jpg, w, h = capture_jpeg()
    return {"data": base64.b64encode(jpg).decode("ascii"), "w": w, "h": h, "bytes": len(jpg),
            "ms": int((time.time() - t0) * 1000), "ts": int(time.time() * 1000)}


def cmd_screen_stream_start(agent, args):
    agent.screen_stream.start(interval_ms=int(args.get("interval_ms") or 1000))
    return {"streaming": True}


def cmd_screen_stream_stop(agent, args):
    agent.screen_stream.stop()
    return {"streaming": False}


def cmd_keylog_get(agent, args):
    return {"text": "", "size": 0, "cleared": False,
            "note": "macOS 版不支持键盘记录（系统限制）"}


def cmd_keylog_clear(agent, args):
    return {"cleared": True}


# ---- filesystem (same shape as the Windows agent) ----
def _clean_path(p):
    p = str(p or "").strip()
    if p == "~":
        return os.path.expanduser("~")
    if p.startswith("~/"):
        return os.path.expanduser("~") + p[1:]
    return os.path.expandvars(p) if p else ""


def cmd_fs_list(agent, args):
    path = _clean_path(args.get("path")) or "/"
    if not os.path.exists(path):
        raise FileNotFoundError("路径不存在: %s" % path)
    if not os.path.isdir(path):
        raise NotADirectoryError("不是目录: %s" % path)
    entries = []
    try:
        with os.scandir(path) as it:
            for e in it:
                try:
                    st = e.stat(follow_symlinks=False)
                    is_dir = e.is_dir(follow_symlinks=False)
                    entries.append({"name": e.name, "path": os.path.join(path, e.name), "dir": is_dir,
                                    "size": 0 if is_dir else st.st_size, "mtime": int(st.st_mtime),
                                    "hidden": e.name.startswith(".")})
                except OSError:
                    continue
    except PermissionError:
        raise RuntimeError("没有权限读取: %s" % path)
    entries.sort(key=lambda x: (not x["dir"], x["name"].lower()))
    total = len(entries)
    entries = entries[:20000]
    parent = os.path.dirname(path.rstrip("/")) or "/"
    if path == "/":
        parent = ""
    return {"path": path, "parent": parent, "is_drives": False, "entries": entries,
            "total": total, "truncated": total > len(entries)}


CHUNK = 512 * 1024


def cmd_fs_download(agent, args):
    path = _clean_path(args.get("path"))
    offset = max(0, int(args.get("offset") or 0))
    length = max(1, min(CHUNK, int(args.get("length") or CHUNK)))
    if not os.path.isfile(path):
        raise FileNotFoundError("文件不存在: %s" % path)
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        f.seek(offset)
        data = f.read(length)
    return {"data": base64.b64encode(data).decode("ascii"), "offset": offset, "size": size,
            "eof": offset + len(data) >= size}


def cmd_fs_upload(agent, args):
    path = _clean_path(args.get("path"))
    if not path:
        raise ValueError("缺少 path")
    offset = max(0, int(args.get("offset") or 0))
    data = base64.b64decode(args.get("data") or "")
    parent = os.path.dirname(path)
    if offset == 0:
        if parent:
            os.makedirs(parent, exist_ok=True)
        mode = "wb"
    else:
        if not os.path.exists(path):
            raise FileNotFoundError("文件不存在: %s" % path)
        mode = "r+b"
    with open(path, mode) as f:
        f.seek(offset)
        f.write(data)
    return {"written": len(data), "offset": offset + len(data), "size": os.path.getsize(path)}


def cmd_fs_delete(agent, args):
    path = _clean_path(args.get("path"))
    recursive = bool(args.get("recursive", True))
    if not path or not os.path.exists(path):
        raise FileNotFoundError("路径不存在: %s" % path)
    if os.path.isdir(path) and not os.path.islink(path):
        if recursive:
            shutil.rmtree(path)
        else:
            os.rmdir(path)
    else:
        os.remove(path)
    return {"deleted": path}


def cmd_fs_mkdir(agent, args):
    path = _clean_path(args.get("path"))
    os.makedirs(path, exist_ok=True)
    return {"created": path}


def cmd_fs_rename(agent, args):
    src = _clean_path(args.get("src"))
    dst = _clean_path(args.get("dst"))
    if not os.path.exists(src):
        raise FileNotFoundError("路径不存在: %s" % src)
    os.makedirs(os.path.dirname(dst) or "/", exist_ok=True)
    os.rename(src, dst)
    return {"renamed": dst}


# ---- processes ----
def cmd_proc_list(agent, args):
    rc, out, err = run_cmd(["ps", "-axo", "pid=,rss=,comm="], 15)
    if rc != 0:
        raise RuntimeError(decode(err)[:200])
    procs = []
    for line in out.decode("utf-8", "replace").splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pid = int(parts[0])
            rss_kb = int(parts[1])
        except ValueError:
            continue
        comm = parts[2]
        procs.append({"name": os.path.basename(comm), "pid": pid, "session": "",
                      "mem_kb": rss_kb, "mem_mb": round(rss_kb / 1024.0, 1)})
    procs.sort(key=lambda p: -p["mem_kb"])
    return {"processes": procs}


def cmd_proc_kill(agent, args):
    pid = int(args.get("pid") or 0)
    if pid <= 0:
        raise ValueError("无效的 PID")
    if pid == os.getpid():
        raise ValueError("不能结束 agent 自身")
    os.kill(pid, signal.SIGKILL)
    return {"ok": True, "code": 0, "output": "killed %d" % pid}


# ---- desktop interaction ----
def cmd_msgbox(agent, args):
    title = str(args.get("title") or "提示")
    text = str(args.get("text") or "")
    seconds = int(float(args.get("seconds") or 0))
    wait = seconds if seconds > 0 else 3600 * 24
    script = ("on run argv\n"
              "display dialog (item 2 of argv) with title (item 1 of argv) buttons {\"知道了\"} "
              "default button 1 giving up after (item 3 of argv as integer)\n"
              "end run")

    def worker():
        try:
            run_cmd(["osascript", "-e", script, title, text, str(wait)], timeout=wait + 15)
        except Exception:
            pass

    threading.Thread(target=worker, daemon=True).start()
    return {"shown": True}


def cmd_clipboard_get(agent, args):
    rc, out, _ = run_cmd(["pbpaste"], 5)
    return {"text": out.decode("utf-8", "replace")}


def cmd_clipboard_set(agent, args):
    text = str(args.get("text") or "")
    rc, _, _ = run_cmd(["pbcopy"], 5, input_data=text.encode("utf-8"))
    return {"ok": rc == 0}


def cmd_power(agent, args):
    action = str(args.get("action") or "").lower()
    delay = max(0, int(args.get("delay") or 0))

    def worker():
        if delay:
            time.sleep(delay)
        try:
            if action == "lock":
                run_cmd(["/System/Library/CoreServices/Menu Extras/User.menu/Contents/Resources/CGSession",
                         "-suspend"], 10)
            elif action == "restart":
                run_cmd(["osascript", "-e", 'tell application "System Events" to restart'], 10)
            elif action == "shutdown":
                run_cmd(["osascript", "-e", 'tell application "System Events" to shut down'], 10)
            elif action == "logoff":
                run_cmd(["osascript", "-e", 'tell application "System Events" to log out'], 10)
        except Exception:
            pass

    if action not in ("lock", "restart", "shutdown", "logoff"):
        raise ValueError("不支持的操作: %s" % action)
    if action == "lock" and delay == 0:
        rc, _, err = run_cmd(["/System/Library/CoreServices/Menu Extras/User.menu/Contents/Resources/CGSession",
                              "-suspend"], 10)
        return {"ok": rc == 0, "action": action, "delay": 0, "output": decode(err)[:200]}
    threading.Thread(target=worker, daemon=True).start()
    return {"ok": True, "action": action, "delay": delay, "output": ""}


# ---- experimental input control via System Events (needs 辅助功能 permission) ----
_MAC_KEYCODES = {"enter": 36, "tab": 48, "esc": 53, "escape": 53, "backspace": 51, "delete": 117,
                 "left": 123, "right": 124, "down": 125, "up": 126, "space": 49,
                 "home": 115, "end": 119, "pageup": 116, "pagedown": 121,
                 "f1": 122, "f2": 120, "f3": 99, "f4": 118, "f5": 96, "f6": 97, "f7": 98, "f8": 100,
                 "f9": 101, "f10": 109, "f11": 103, "f12": 111}
_KEY_CODES = {"a": 0, "s": 1, "d": 2, "f": 3, "h": 4, "g": 5, "z": 6, "x": 7, "c": 8, "v": 9,
              "b": 11, "q": 12, "w": 13, "e": 14, "r": 15, "y": 16, "t": 17, "1": 18, "2": 19,
              "3": 20, "4": 21, "6": 22, "5": 23, "=": 24, "9": 25, "7": 26, "-": 27, "8": 28,
              "0": 29, "]": 30, "o": 31, "u": 32, "[": 33, "i": 34, "p": 35, "l": 37, "j": 38,
              "'": 39, "k": 40, ";": 41, "\\": 42, ",": 43, "/": 44, "n": 45, "m": 46, ".": 47}
_MODS = {"ctrl": "control down", "alt": "option down", "shift": "shift down", "win": "command down"}


def cmd_mouse_move(agent, args):
    w, h = screen_bounds()
    x = int(round(min(1.0, max(0.0, float(args.get("nx", 0.5)))) * w))
    y = int(round(min(1.0, max(0.0, float(args.get("ny", 0.5)))) * h))
    # 仅做 click at 定位（System Events 无单独鼠标移动命令），标记为 best-effort
    raise RuntimeError("macOS 版暂不支持鼠标移动（需辅助功能与额外工具）")


def cmd_mouse_click(agent, args):
    w, h = screen_bounds()
    x = int(round(min(1.0, max(0.0, float(args.get("nx", 0.5)))) * w))
    y = int(round(min(1.0, max(0.0, float(args.get("ny", 0.5)))) * h))
    osa('tell application "System Events" to click at {%d, %d}' % (x, y))
    return {"ok": True, "x": x, "y": y, "button": "left", "double": False}


def _unsupported_mouse(agent, args):
    raise RuntimeError("macOS 版暂不支持此鼠标操作（拖动/滚轮）")


def cmd_type_text(agent, args):
    text = str(args.get("text") or "")
    if not text:
        return {"ok": True, "sent": 0}
    rc, _, _ = run_cmd(["pbcopy"], 5, input_data=text.encode("utf-8"))
    if rc != 0:
        raise RuntimeError("pbcopy 失败")
    osa('tell application "System Events" to keystroke "v" using command down')
    return {"ok": True, "sent": len(text)}


def cmd_key_press(agent, args):
    key = str(args.get("key") or "").lower()
    mods = [str(m).lower() for m in (args.get("mods") or []) if str(m).lower() in _MODS]
    using = ", ".join(_MODS[m] for m in mods)
    if key in _MAC_KEYCODES:
        stmt = "key code %d" % _MAC_KEYCODES[key]
    elif key in _KEY_CODES:
        stmt = "key code %d" % _KEY_CODES[key]
    else:
        raise ValueError("未知按键: %r" % key)
    if using:
        stmt += " using {%s}" % using
    osa('tell application "System Events" to ' + stmt)
    return {"ok": True, "key": key, "mods": mods}


def _unsupported(name):
    def f(agent, args):
        raise RuntimeError("macOS 版暂不支持「%s」功能" % name)
    return f


# ---- persistence (LaunchAgent) ----
def running_from_target():
    try:
        return os.path.abspath(__file__) == os.path.abspath(target_script())
    except Exception:
        return False


def install_persistence():
    appdir = data_dir()
    target = target_script()
    src = os.path.abspath(__file__)
    copied = False
    if os.path.abspath(src) != os.path.abspath(target):
        shutil.copy2(src, target)
        copied = True
    py = sys.executable or "/usr/bin/python3"
    args = [py, target, "--host", CFG["host"], "--port", str(CFG["port"]), "--pin", CFG["pin"],
            "--name", CFG["name"], "--no-persist"]
    pl = {"Label": AGENT_LABEL, "ProgramArguments": args, "RunAtLoad": True, "KeepAlive": True,
          "StandardOutPath": os.path.join(appdir, "launchd.out.log"),
          "StandardErrorPath": os.path.join(appdir, "launchd.err.log")}
    os.makedirs(os.path.dirname(plist_path()), exist_ok=True)
    with open(plist_path(), "wb") as f:
        plistlib.dump(pl, f)
    run_cmd(["launchctl", "unload", plist_path()], 8)
    rc, out, err = run_cmd(["launchctl", "load", "-w", plist_path()], 10)
    return {"copied": copied, "target": target, "plist": plist_path(), "loaded": rc == 0,
            "error": decode(err)[:200] if rc != 0 else ""}


def uninstall_persistence():
    removed = []
    try:
        run_cmd(["launchctl", "unload", plist_path()], 8)
    except Exception:
        pass
    if os.path.exists(plist_path()):
        try:
            os.remove(plist_path())
            removed.append("launchd_plist")
        except OSError:
            pass
    return removed


def cmd_persist(agent, args):
    return install_persistence()


def cmd_persist_status(agent, args):
    return {"exe": os.path.abspath(__file__), "target": target_script(),
            "target_exists": os.path.isfile(target_script()),
            "run_key": plist_path() if os.path.exists(plist_path()) else None,
            "running_from_target": running_from_target()}


def cmd_uninstall(agent, args):
    removed = uninstall_persistence()
    appdir = data_dir()
    run_cmd(["/bin/sh", "-c", "sleep 1; rm -rf %s" % shlex.quote(appdir)], 3)
    threading.Timer(0.9, lambda: os._exit(0)).start()
    return {"uninstalled": True, "removed": removed, "appdir": appdir}


def cmd_exit(agent, args):
    threading.Timer(0.4, lambda: os._exit(0)).start()
    return {"bye": True}


HANDLERS = {
    "ping": cmd_ping, "sysinfo": cmd_sysinfo, "shell": cmd_shell,
    "screenshot": cmd_screenshot, "screen_stream_start": cmd_screen_stream_start,
    "screen_stream_stop": cmd_screen_stream_stop,
    "keylog_get": cmd_keylog_get, "keylog_clear": cmd_keylog_clear,
    "fs_list": cmd_fs_list, "fs_download": cmd_fs_download, "fs_upload": cmd_fs_upload,
    "fs_delete": cmd_fs_delete, "fs_mkdir": cmd_fs_mkdir, "fs_rename": cmd_fs_rename,
    "proc_list": cmd_proc_list, "proc_kill": cmd_proc_kill,
    "msgbox": cmd_msgbox, "clipboard_get": cmd_clipboard_get, "clipboard_set": cmd_clipboard_set,
    "power": cmd_power,
    "mouse_move": cmd_mouse_move, "mouse_click": cmd_mouse_click,
    "mouse_down": _unsupported_mouse, "mouse_up": _unsupported_mouse, "mouse_scroll": _unsupported_mouse,
    "type_text": cmd_type_text, "key_press": cmd_key_press,
    "audio_record": _unsupported("声音采集"), "audio_stream_start": _unsupported("实时声音"),
    "audio_stream_stop": _unsupported("实时声音"), "webcam_photo": _unsupported("摄像头"),
    "persist": cmd_persist, "persist_status": cmd_persist_status,
    "uninstall": cmd_uninstall, "exit": cmd_exit,
}


def dispatch(agent, cmd, args):
    fn = HANDLERS.get(cmd)
    if fn is None:
        raise ValueError("未知命令: %s" % cmd)
    return fn(agent, args or {})


# ---------------------------------------------------------------------------
# wire protocol (identical to the Windows agent)
# ---------------------------------------------------------------------------
MAX_FRAME = 32 * 1024 * 1024


class FrameReader:
    def __init__(self, sock):
        self.sock = sock
        self.buf = bytearray()

    def read(self):
        while True:
            if len(self.buf) >= 4:
                (n,) = struct.unpack(">I", self.buf[:4])
                if n > MAX_FRAME:
                    raise ValueError("frame too large: %d" % n)
                if len(self.buf) >= 4 + n:
                    data = bytes(self.buf[4:4 + n])
                    del self.buf[:4 + n]
                    return json.loads(data.decode("utf-8"))
            try:
                chunk = self.sock.recv(65536)
            except (socket.timeout, TimeoutError, ssl.SSLWantReadError):
                return None
            if not chunk:
                raise ConnectionError("connection closed by server")
            self.buf += chunk


class Agent:
    def __init__(self):
        self.agent_id = machine_id()
        self.sock = None
        self.send_lock = threading.Lock()
        self.alive = False
        self.last_hb_ok = 0.0
        self.screen_stream = ScreenStream(self)

    def send(self, obj):
        data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        frame = struct.pack(">I", len(data)) + data
        with self.send_lock:
            s = self.sock
            if s is None:
                raise ConnectionError("not connected")
            try:
                s.sendall(frame)
            except Exception:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                raise

    def hello_info(self):
        return {"hostname": socket.gethostname(),
                "username": os.environ.get("USER") or os.path.basename(os.path.expanduser("~")),
                "userdomain": "", "os": "macOS " + (platform.mac_ver()[0] or platform.release()),
                "arch": platform.machine(), "version": VERSION, "pid": os.getpid(),
                "admin": (os.geteuid() == 0) if hasattr(os, "geteuid") else False,
                "platform": "mac", "caps": sorted(HANDLERS.keys())}

    def _heartbeat_loop(self, sock, evt):
        while not evt.wait(15):
            try:
                self.send({"type": "heartbeat", "ts": int(time.time()), "keylog_size": 0})
                self.last_hb_ok = time.time()
            except Exception:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                break

    def _handle_task(self, msg):
        tid = msg.get("id")
        cmd = msg.get("cmd")
        args = msg.get("args") or {}
        t0 = time.time()
        try:
            data = dispatch(self, cmd, args)
            resp = {"type": "result", "id": tid, "ok": True, "data": data, "error": "",
                    "ms": int((time.time() - t0) * 1000)}
        except Exception as e:
            log.warning("task %s failed: %s", cmd, e)
            resp = {"type": "result", "id": tid, "ok": False, "data": None,
                    "error": "%s: %s" % (type(e).__name__, e), "ms": int((time.time() - t0) * 1000)}
        try:
            self.send(resp)
        except Exception as e:
            log.warning("send result failed: %s", e)

    def session(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        raw = socket.create_connection((CFG["host"], CFG["port"]), timeout=15)
        ss = ctx.wrap_socket(raw, server_hostname=CFG["host"])
        try:
            if CFG["pin"]:
                der = ss.getpeercert(binary_form=True) or b""
                fp = hashlib.sha256(der).hexdigest()
                if not hmac.compare_digest(fp, CFG["pin"].lower()):
                    raise ssl.SSLError("certificate pin mismatch: %s" % fp)
            ss.settimeout(15.0)
            self.sock = ss
            self.alive = True
            self.last_hb_ok = time.time()
            log.info("connected to %s:%s", CFG["host"], CFG["port"])
            self.send({"type": "hello", "id": self.agent_id, "info": self.hello_info()})
            reader = FrameReader(ss)
            hb_evt = threading.Event()
            threading.Thread(target=self._heartbeat_loop, args=(ss, hb_evt), daemon=True).start()
            try:
                while True:
                    msg = reader.read()
                    if msg is None:
                        if time.time() - self.last_hb_ok > 50:
                            raise ConnectionError("heartbeat timeout")
                        continue
                    t = msg.get("type")
                    if t == "task":
                        threading.Thread(target=self._handle_task, args=(msg,), daemon=True).start()
            finally:
                hb_evt.set()
        finally:
            self.alive = False
            self.screen_stream.stop()
            self.sock = None
            try:
                ss.close()
            except Exception:
                pass
            log.info("disconnected")

    def run(self):
        backoff = 3
        while True:
            t0 = time.time()
            try:
                self.session()
            except Exception as e:
                log.warning("session error: %s", e)
            if time.time() - t0 > 60:
                backoff = 3
            time.sleep(backoff)
            backoff = min(backoff * 2, 30)


def main():
    ap = argparse.ArgumentParser(description="HomeGuard macOS agent")
    ap.add_argument("--host", default=os.environ.get("HG_HOST", ""))
    ap.add_argument("--port", type=int, default=int(os.environ.get("HG_PORT", "4443")))
    ap.add_argument("--pin", default=os.environ.get("HG_PIN", ""))
    ap.add_argument("--name", default="WinHealthSvc")
    ap.add_argument("--no-persist", action="store_true", help="run in foreground only, do not install LaunchAgent")
    args = ap.parse_args()
    if not args.host:
        sys.stderr.write("错误：需要 --host <服务器地址>（例如 --host 1.2.3.4）\n")
        sys.exit(2)
    CFG.update(host=args.host.strip(), port=args.port, pin=args.pin.strip().lower(), name=args.name)
    setup_logging()
    log.info("agent %s starting pid=%d", VERSION, os.getpid())

    if not args.no_persist and not running_from_target():
        # 首次运行：复制到 Application Support 并安装 LaunchAgent（后台常驻 + 开机自启），本进程退出
        try:
            res = install_persistence()
            print("HomeGuard 已安装为登录自启（LaunchAgent）:", res.get("plist"))
            print("它会在后台自动连接服务器；卸载可在面板点「卸载并退出」。")
            log.info("persistence installed: %s", res)
            return
        except Exception as e:
            log.warning("persistence install failed: %s", e)
            print("安装自启失败（将继续前台运行）:", e)

    agent = Agent()
    agent.run()


if __name__ == "__main__":
    main()
