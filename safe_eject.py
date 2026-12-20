# -*- coding: utf-8 -*-
"""
安全拔盘助手
找出占用移动硬盘的进程，确认后结束它们，然后安全弹出硬盘。
"""
import os
import sys
import re
import json
import ctypes
import subprocess
import threading
import queue
import time
from ctypes import wintypes
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TOOLS_DIR = os.path.join(BASE_DIR, "tools")

IS_64BIT = ctypes.sizeof(ctypes.c_void_p) == 8
HANDLE_EXE = os.path.join(TOOLS_DIR, "handle64.exe" if IS_64BIT else "handle.exe")


def ensure_handle_tool():
    """确保 handle 工具存在；不存在则联网下载并解压。返回 (路径, 错误信息)"""
    if os.path.isfile(HANDLE_EXE):
        return HANDLE_EXE, None
    try:
        import io
        import zipfile
        import urllib.request
        os.makedirs(TOOLS_DIR, exist_ok=True)
        url = "https://download.sysinternals.com/files/Handle.zip"
        data = urllib.request.urlopen(url, timeout=30).read()
        z = zipfile.ZipFile(io.BytesIO(data))
        name = "handle64.exe" if IS_64BIT else "handle.exe"
        if name not in z.namelist():
            return None, "下载的压缩包里缺少 %s" % name
        with open(HANDLE_EXE, "wb") as f:
            f.write(z.read(name))
        return HANDLE_EXE, None
    except Exception as e:
        return None, "下载 handle 工具失败：%s（可手动下载 Handle.zip 放到 tools 目录）" % e


DRIVE_TYPE_NAMES = {
    0: "未知", 1: "不可识别", 2: "可移动", 3: "固定",
    4: "网络", 5: "光驱", 6: "RAM 盘",
}


# ---------------------------------------------------------------------------
# Win32 基础辅助
# ---------------------------------------------------------------------------
def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def fmt_size(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return ("%d %s" % (int(n), unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0
    return "%.1f PB" % n


def list_drives():
    """用 Win32 API 枚举本地磁盘，返回 [{root,letter,type,label,total,free}]"""
    buf = ctypes.create_unicode_buffer(512)
    ctypes.windll.kernel32.GetLogicalDriveStringsW(512, buf)
    # .value 会在第一个 \0 处截断，用 wstring_at 读完整缓冲区
    raw = ctypes.wstring_at(buf, len(buf))
    drives = []
    for token in raw.split("\x00"):
        if not token:
            continue
        root = token[:3]  # 形如 "C:\"
        if len(root) == 3 and root[1] == ":" and root[2] == "\\":
            dtype = ctypes.windll.kernel32.GetDriveTypeW(root)
            label_buf = ctypes.create_unicode_buffer(256)
            fs_buf = ctypes.create_unicode_buffer(256)
            ctypes.windll.kernel32.GetVolumeInformationW(
                root, label_buf, 256, None, None, None, fs_buf, 256
            )
            total = ctypes.c_ulonglong(0)
            free = ctypes.c_ulonglong(0)
            ctypes.windll.kernel32.GetDiskFreeSpaceExW(
                root, None, ctypes.byref(total), ctypes.byref(free)
            )
            drives.append({
                "root": root,
                "letter": root[:2],           # "C:"
                "type": dtype,
                "type_name": DRIVE_TYPE_NAMES.get(dtype, "未知"),
                "label": label_buf.value or "(无卷标)",
                "total": total.value,
                "free": free.value,
            })
    return drives


# ---------------------------------------------------------------------------
# 进程信息（通过 PowerShell WMI 批量取，一次调用）
# ---------------------------------------------------------------------------
def get_all_processes():
    ps = (
        "Get-CimInstance Win32_Process | "
        "Select-Object ProcessId,Name,ExecutablePath,CommandLine | "
        "ConvertTo-Json -Compress -Depth 2"
    )
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True, text=True, timeout=40,
            creationflags=0x08000000,  # CREATE_NO_WINDOW
        )
        if not r.stdout.strip():
            return {}
        data = json.loads(r.stdout)
        if isinstance(data, dict):
            data = [data]
        return {int(p["ProcessId"]): p for p in data if p.get("ProcessId")}
    except Exception:
        return {}


# ---------------------------------------------------------------------------
# 扫描一：快速扫描（进程可执行文件 / 命令行 在目标盘上）
# ---------------------------------------------------------------------------
def scan_fast(letter, all_procs):
    result = {}
    prefix = letter + "\\"
    for pid, p in all_procs.items():
        exe = p.get("ExecutablePath") or ""
        cmd = p.get("CommandLine") or ""
        hits = []
        if exe.lower().startswith(prefix.lower()):
            hits.append(exe)
        # 命令行里出现盘符，例如 Steam 启动参数带 E:\games\...
        if cmd and re.search(re.escape(letter) + r"\\", cmd, re.I):
            hits.append((cmd[:160] + ("…" if len(cmd) > 160 else "")))
        if hits:
            result[pid] = {
                "name": p.get("Name") or "?",
                "exe": exe,
                "files": hits,
                "source": "快速",
            }
    return result


# ---------------------------------------------------------------------------
# 扫描二：深度扫描（handle64.exe，能抓到数据文件句柄）
# ---------------------------------------------------------------------------
HANDLE_LINE = re.compile(
    r"^(?P<name>.+?)\s+pid:\s*(?P<pid>\d+)\s+type:\s*(?P<type>\S+)\s+"
    r"(?P<h>[0-9A-Fa-f]+):\s+(?P<path>.+)$"
)


def scan_deep(letter, all_procs, progress=None):
    tool, err = ensure_handle_tool()
    if err:
        return {}, err
    try:
        # handle 的 name 参数是"片段匹配"，传 "E:" 即可匹配该盘所有路径
        r = subprocess.run(
            [tool, "-nobanner", "-accepteula", letter],
            capture_output=True, text=True, timeout=180,
            creationflags=0x08000000,
        )
    except subprocess.TimeoutExpired:
        return {}, "扫描超时，请重试"
    except Exception as e:
        return {}, "无法运行 handle 工具：%s" % e

    out = r.stdout or ""
    found = {}
    for line in out.splitlines():
        m = HANDLE_LINE.match(line.strip())
        if not m:
            continue
        try:
            pid = int(m.group("pid"))
        except ValueError:
            continue
        path = m.group("path").strip()
        if not path.lower().startswith(letter.lower()):
            continue
        info = found.setdefault(pid, {
            "name": m.group("name").strip(),
            "exe": "",
            "files": [],
            "source": "深度",
        })
        if len(info["files"]) < 12 and path not in info["files"]:
            info["files"].append(path)

    # 用 WMI 补充完整进程名和可执行文件路径
    for pid, info in found.items():
        p = all_procs.get(pid)
        if p:
            info["name"] = p.get("Name") or info["name"]
            info["exe"] = p.get("ExecutablePath") or ""

    return found, None


# ---------------------------------------------------------------------------
# 结束进程
# ---------------------------------------------------------------------------
def terminate_processes(pids):
    results = []
    for pid in pids:
        # 先尝试温和关闭（对有窗口的程序发 WM_CLOSE）
        try:
            r = subprocess.run(
                ["taskkill", "/PID", str(pid)],
                capture_output=True, text=True, timeout=10,
                creationflags=0x08000000,
            )
            ok = r.returncode == 0
        except Exception:
            ok = False
        if not ok:
            try:
                r = subprocess.run(
                    ["taskkill", "/PID", str(pid), "/F", "/T"],
                    capture_output=True, text=True, timeout=10,
                    creationflags=0x08000000,
                )
                ok = r.returncode == 0
            except Exception:
                ok = False
        results.append((pid, ok))
    return results


# ---------------------------------------------------------------------------
# 安全弹出
# ---------------------------------------------------------------------------
def eject_volume(letter):
    """通过 IOCTL_STORAGE_EJECT_MEDIA 尝试弹出卷"""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    kernel32.DeviceIoControl.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
        wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    ]
    path = "\\\\.\\" + letter  # 形如 \\.\E:
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    SHARE = 0x01 | 0x02
    OPEN_EXISTING = 3
    IOCTL_STORAGE_EJECT_MEDIA = 0x002D4808

    h = kernel32.CreateFileW(
        path, GENERIC_READ | GENERIC_WRITE, SHARE, None, OPEN_EXISTING, 0, None
    )
    invalid = ctypes.c_void_p(-1).value
    if not h or h == invalid:
        return False, "无法打开设备句柄（错误码 %d）" % ctypes.get_last_error()
    out = wintypes.DWORD(0)
    ok = kernel32.DeviceIoControl(
        h, IOCTL_STORAGE_EJECT_MEDIA, None, 0, None, 0, ctypes.byref(out), None
    )
    err = ctypes.get_last_error()
    kernel32.CloseHandle(h)
    if ok:
        return True, "硬盘已安全弹出，现在可以拔掉了。"
    return False, "系统拒绝了弹出请求（错误码 %d）。" % err


def open_eject_dialog():
    """兜底：打开 Windows 自带的“安全删除硬件”窗口"""
    try:
        subprocess.Popen(
            ["rundll32.exe", "shell32.dll,Control_RunDLL", "hotplug.dll"],
            creationflags=0x08000000,
        )
        return True
    except Exception:
        return False


def restart_as_admin():
    try:
        params = " ".join('"%s"' % a for a in sys.argv)
        ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, params, None, 1
        )
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------
class App:
    def __init__(self, root):
        self.root = root
        self.root.title("安全拔盘助手")
        self.root.geometry("900x680")
        self.root.minsize(760, 560)

        self.drives = []
        self.all_procs = {}
        self.results = {}
        self.msg_queue = queue.Queue()
        self.busy = False

        self._build_ui()
        self._refresh_drives()
        self._poll_queue()

        if not is_admin():
            self._log("提示：当前不是管理员权限，部分系统进程可能无法识别。可点右上角“以管理员重启”。")

    # ---------------- UI ----------------
    def _build_ui(self):
        style = ttk.Style()
        try:
            style.theme_use("vista")
        except Exception:
            pass

        top = ttk.Frame(self.root, padding=12)
        top.pack(fill="x")

        ttk.Label(top, text="选择硬盘：", font=("微软雅黑", 10)).pack(side="left")
        self.drive_var = tk.StringVar()
        self.drive_combo = ttk.Combobox(top, textvariable=self.drive_var, state="readonly", width=52)
        self.drive_combo.pack(side="left", padx=6)
        self.drive_combo.bind("<<ComboboxSelected>>", lambda e: self._on_drive_selected())
        ttk.Button(top, text="刷新盘符", command=self._refresh_drives).pack(side="left", padx=4)
        if not is_admin():
            ttk.Button(top, text="以管理员重启", command=self._on_elevate).pack(side="left", padx=4)

        btn_bar = ttk.Frame(self.root, padding=(12, 4))
        btn_bar.pack(fill="x")
        self.btn_quick = ttk.Button(btn_bar, text="① 快速扫描（约 1 秒）", command=lambda: self._start_scan("fast"))
        self.btn_quick.pack(side="left", padx=4)
        self.btn_deep = ttk.Button(btn_bar, text="② 深度扫描（约 40 秒，最准）", command=lambda: self._start_scan("deep"))
        self.btn_deep.pack(side="left", padx=4)
        ttk.Button(btn_bar, text="清空结果", command=self._clear_results).pack(side="left", padx=4)
        self.status_var = tk.StringVar(value="就绪")
        ttk.Label(btn_bar, textvariable=self.status_var, foreground="#0a6").pack(side="right")

        self.progress = ttk.Progressbar(self.root, mode="indeterminate")
        self.progress.pack(fill="x", padx=12, pady=(0, 2))

        mid = ttk.LabelFrame(self.root, text="占用进程列表（点“选”列打勾，可多选）", padding=8)
        mid.pack(fill="both", expand=True, padx=12, pady=4)

        cols = ("sel", "name", "pid", "count", "path")
        self.tree = ttk.Treeview(mid, columns=cols, show="headings", height=10, selectmode="none")
        for c, text, w in zip(cols, ("选", "进程名", "PID", "文件数", "占用路径（示例）"), (44, 190, 80, 70, 460)):
            self.tree.heading(c, text=text)
            self.tree.column(c, width=w, anchor="w")
        sb = ttk.Scrollbar(mid, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.tree.bind("<ButtonRelease-1>", self._on_tree_click)
        self.tree.bind("<Double-1>", self._show_details)

        action = ttk.Frame(self.root, padding=(12, 4))
        action.pack(fill="x")
        ttk.Button(action, text="结束选中进程", command=self._on_kill).pack(side="left", padx=4)
        ttk.Button(action, text="扫描并重试弹出", command=self._on_rescan_eject).pack(side="left", padx=4)
        ttk.Button(action, text="安全退出硬盘", command=self._on_eject).pack(side="left", padx=4)
        ttk.Button(action, text="打开系统弹出窗口", command=self._on_open_dialog).pack(side="left", padx=4)

        log_frame = ttk.LabelFrame(self.root, text="日志", padding=8)
        log_frame.pack(fill="both", expand=False, padx=12, pady=(4, 12))
        self.log = scrolledtext.ScrolledText(log_frame, height=7, font=("Consolas", 9), state="disabled")
        self.log.pack(fill="both", expand=True)

    # ---------------- 日志与队列 ----------------
    def _log(self, text):
        self.msg_queue.put(("log", text))

    def _poll_queue(self):
        try:
            while True:
                kind, payload = self.msg_queue.get_nowait()
                if kind == "log":
                    self.log.configure(state="normal")
                    self.log.insert("end", payload + "\n")
                    self.log.see("end")
                    self.log.configure(state="disabled")
                elif kind == "status":
                    self.status_var.set(payload)
                elif kind == "scan_done":
                    self._apply_results(payload)
                elif kind == "unlock":
                    self.busy = False
                    self.progress.stop()
                    self._set_buttons(True)
        except queue.Empty:
            pass
        self.root.after(120, self._poll_queue)

    def _set_buttons(self, enabled):
        state = "normal" if enabled else "disabled"
        self.btn_quick.configure(state=state)
        self.btn_deep.configure(state=state)

    # ---------------- 盘符 ----------------
    def _refresh_drives(self):
        self.drives = list_drives()
        labels = []
        for d in self.drives:
            labels.append(
                "%s  [%s]  %s  共%s 剩%s" % (
                    d["letter"], d["type_name"], d["label"],
                    fmt_size(d["total"]), fmt_size(d["free"]),
                )
            )
        self.drive_combo["values"] = labels
        if labels:
            self.drive_combo.current(0)
            self._on_drive_selected()
        self._log("已刷新盘符，共 %d 个。" % len(labels))

    def _selected_letter(self):
        idx = self.drive_combo.current()
        if idx < 0 or idx >= len(self.drives):
            return None
        return self.drives[idx]["letter"]

    def _on_drive_selected(self):
        self._clear_results()
        letter = self._selected_letter()
        if letter:
            self._log("已选择 %s，点“快速扫描”或“深度扫描”开始查找占用。" % letter)

    def _on_elevate(self):
        if restart_as_admin():
            self.root.destroy()

    # ---------------- 扫描 ----------------
    def _start_scan(self, mode):
        if self.busy:
            return
        letter = self._selected_letter()
        if not letter:
            messagebox.showwarning("未选择", "请先选择一个硬盘。")
            return
        self.busy = True
        self._set_buttons(False)
        self.status_var.set("正在扫描…")
        self.progress.start(12)
        self._clear_results()
        if mode == "fast":
            self._log("快速扫描 %s 中…" % letter)
        else:
            self._log("深度扫描 %s 中，需要约 40 秒，请稍候…" % letter)

        def worker():
            procs = get_all_processes()
            if mode == "fast":
                found, err = scan_fast(letter, procs), None
            else:
                found, err = scan_deep(letter, procs)
            if err:
                self._log("扫描失败：%s" % err)
                self.msg_queue.put(("status", "扫描失败"))
            else:
                self.all_procs = procs
                self.msg_queue.put(("scan_done", (letter, found, mode)))
                self.msg_queue.put(("status", "扫描完成"))
            self.msg_queue.put(("unlock", None))
        threading.Thread(target=worker, daemon=True).start()

    def _apply_results(self, payload):
        letter, found, mode = payload
        self.results = found
        for row in self.tree.get_children():
            self.tree.delete(row)
        if not found:
            self._log("%s 扫描完成：没有发现明显占用 %s 的进程。" % (mode, letter))
            return
        for pid in sorted(found, key=lambda p: found[p]["name"].lower()):
            info = found[pid]
            sample = info["files"][0] if info["files"] else (info.get("exe") or "")
            self.tree.insert("", "end", iid=str(pid), values=(
                "☐", info["name"], pid, len(info["files"]), sample
            ))
        self._log("%s 扫描完成：发现 %d 个进程占用 %s。" % (mode, len(found), letter))
        self._log("提示：结束进程可能导致该程序未保存的数据丢失，请确认后再操作。")

    def _clear_results(self):
        self.results = {}
        for row in self.tree.get_children():
            self.tree.delete(row)

    def _on_tree_click(self, event):
        row = self.tree.identify_row(event.y)
        col = self.tree.identify_column(event.x)
        if not row or col != "#1":
            return
        vals = list(self.tree.item(row, "values"))
        vals[0] = "☑" if vals[0] == "☐" else "☐"
        self.tree.item(row, values=vals)

    def _show_details(self, event):
        row = self.tree.identify_row(event.y)
        if not row:
            return
        pid = int(row)
        info = self.results.get(pid)
        if not info:
            return
        detail = "PID %d  %s\n占用文件：\n%s" % (
            pid, info["name"], "\n".join("  " + f for f in info["files"]) or "  （无）"
        )
        messagebox.showinfo("详细信息", detail)

    # ---------------- 操作 ----------------
    def _selected_pids(self):
        pids = []
        for row in self.tree.get_children():
            if self.tree.item(row, "values")[0] == "☑":
                try:
                    pids.append(int(row))
                except ValueError:
                    pass
        return pids

    def _on_kill(self):
        pids = self._selected_pids()
        if not pids:
            messagebox.showinfo("未选择", "请先在“选”列打勾选择要结束的进程。")
            return
        names = ", ".join("%s(%d)" % (self.results[p]["name"], p) for p in pids if p in self.results)
        if not messagebox.askyesno(
            "确认结束进程",
            "即将结束以下进程：\n%s\n\n未保存的数据可能丢失，确定继续吗？" % names
        ):
            return
        results = terminate_processes(pids)
        ok = [str(p) for p, s in results if s]
        fail = [str(p) for p, s in results if not s]
        if ok:
            self._log("已结束进程 PID：%s" % ", ".join(ok))
        if fail:
            self._log("以下进程结束失败（可能已退出或权限不足）：%s" % ", ".join(fail))
        for p in ok:
            if self.tree.exists(str(p)):
                self.tree.delete(str(p))

    def _on_eject(self):
        letter = self._selected_letter()
        if not letter:
            return
        self.status_var.set("正在弹出…")
        ok, msg = eject_volume(letter)
        self._log(msg if ok else "自动弹出失败：" + msg)
        if not ok:
            self._log("已为你打开系统“安全删除硬件”窗口，请在里面点你的硬盘。")
            open_eject_dialog()
        self.status_var.set("就绪" if ok else "需手动弹出")

    def _on_open_dialog(self):
        if open_eject_dialog():
            self._log("已打开系统“安全删除硬件”窗口。")
        else:
            self._log("打开系统窗口失败。")

    def _on_rescan_eject(self):
        """结束进程后重新扫描，若没有占用就自动弹出"""
        letter = self._selected_letter()
        if not letter:
            return
        if self.busy:
            return
        self.busy = True
        self._set_buttons(False)
        self.status_var.set("复查中…")
        self.progress.start(12)
        self._log("复查 %s 是否还有占用…" % letter)

        def worker():
            procs = get_all_processes()
            found, err = scan_deep(letter, procs)
            if err:
                self._log("复查失败：%s" % err)
            elif found:
                self.msg_queue.put(("scan_done", (letter, found, "复查")))
                self._log("仍有 %d 个进程占用，请先结束它们。" % len(found))
            else:
                self._log("没有发现占用，正在尝试安全弹出…")
                ok, msg = eject_volume(letter)
                self._log(msg if ok else "自动弹出失败：" + msg + " 已打开系统窗口兜底。")
                if not ok:
                    open_eject_dialog()
            self.msg_queue.put(("status", "就绪"))
            self.msg_queue.put(("unlock", None))
        threading.Thread(target=worker, daemon=True).start()


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
