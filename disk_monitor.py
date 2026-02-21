
import os
import sys
import time
import json
import shutil 
import hashlib
import logging
import argparse
import threading
import subprocess
from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict, deque
from typing import Optional

# ── Third-party imports ───────────────────────────────────────────────────────
try:
    import psutil
    from colorama import init as colorama_init, Fore, Style, Back
    from rich.console import Console
    from rich.table import Table
    from rich.progress import Progress, BarColumn, TextColumn, TimeElapsedColumn
    from rich.panel import Panel
    from rich.live import Live
    from rich.layout import Layout
    from rich.text import Text
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
except ImportError:
    print("Installing required packages...")
    subprocess.check_call([
        sys.executable, "-m", "pip", "install",
        "psutil", "colorama", "rich", "watchdog",
        "--break-system-packages", "-q"
    ])
    import psutil
    from colorama import init as colorama_init, Fore, Style, Back
    from rich.console import Console
    from rich.table import Table
    from rich.progress import Progress, BarColumn, TextColumn, TimeElapsedColumn
    from rich.panel import Panel
    from rich.live import Live
    from rich.layout import Layout
    from rich.text import Text
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler

colorama_init(autoreset=True)
console = Console()

# ── Constants ─────────────────────────────────────────────────────────────────
VERSION = "2.0.0"
GB = 1024 ** 3
MB = 1024 ** 2
KB = 1024

CRITICAL_DISK_THRESHOLD = 90   # percent
WARNING_DISK_THRESHOLD  = 75   # percent
LARGE_FOLDER_THRESHOLD  = GB   # 1 GB

# Paths that are safe to clean (cross-platform)
CLEANUP_TARGETS = {
    "Windows Temp":         [r"C:\Windows\Temp"],
    "User Temp":            [os.environ.get("TEMP", ""), os.environ.get("TMP", "")],
    "Prefetch":             [r"C:\Windows\Prefetch"],
    "Windows Update Cache": [r"C:\Windows\SoftwareDistribution\Download"],
    "Recycle Bin":          [],   # handled via winshell / os
    "Linux /tmp":           ["/tmp"],
    "Linux /var/tmp":       ["/var/tmp"],
    "Linux apt cache":      ["/var/cache/apt/archives"],
    "macOS /private/tmp":   ["/private/tmp"],
    "macOS ~/Library/Caches": [
        os.path.expanduser("~/Library/Caches")
    ],
}

LOG_DIR  = Path.home() / "DiskGuard_Logs"
LOG_DIR.mkdir(exist_ok=True)

# ── Logging setup ─────────────────────────────────────────────────────────────
def setup_logger(verbose: bool = False) -> logging.Logger:
    logger = logging.getLogger("DiskGuard")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    fh = logging.FileHandler(LOG_DIR / f"diskguard_{datetime.now():%Y%m%d_%H%M%S}.log")
    fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    logger.addHandler(fh)
    return logger

# ── Helpers ───────────────────────────────────────────────────────────────────
def fmt_size(n: int) -> str:
    """Human-readable file size."""
    for unit, div in [("TB", GB*1024), ("GB", GB), ("MB", MB), ("KB", KB)]:
        if n >= div:
            return f"{n/div:.2f} {unit}"
    return f"{n} B"

def fmt_pct(used: float, total: float) -> str:
    pct = used / total * 100 if total else 0
    color = (Fore.RED if pct > CRITICAL_DISK_THRESHOLD
             else Fore.YELLOW if pct > WARNING_DISK_THRESHOLD
             else Fore.GREEN)
    return f"{color}{pct:.1f}%{Style.RESET_ALL}"

def draw_bar(used: float, total: float, width: int = 30) -> str:
    pct  = used / total if total else 0
    fill = int(pct * width)
    bar  = "█" * fill + "░" * (width - fill)
    color = (Fore.RED if pct > CRITICAL_DISK_THRESHOLD / 100
             else Fore.YELLOW if pct > WARNING_DISK_THRESHOLD / 100
             else Fore.GREEN)
    return f"{color}[{bar}]{Style.RESET_ALL}"

# ── File Event Handler ────────────────────────────────────────────────────────
class NewFileTracker(FileSystemEventHandler):
    """Watchdog handler that records every new / modified file."""

    def __init__(self, logger: logging.Logger, max_records: int = 5000):
        super().__init__()
        self.logger      = logger
        self.new_files   : list[dict] = []
        self.process_map : dict[str, list[str]] = defaultdict(list)
        self._lock       = threading.Lock()
        self._recent     : deque = deque(maxlen=max_records)

    def _record(self, event_type: str, path: str):
        entry = {
            "time":  datetime.now().isoformat(),
            "type":  event_type,
            "path":  path,
            "size":  self._safe_size(path),
        }
        with self._lock:
            self.new_files.append(entry)
            self._recent.appendleft(entry)
        self.logger.debug(f"[{event_type}] {path}")

    @staticmethod
    def _safe_size(path: str) -> int:
        try:
            return os.path.getsize(path)
        except OSError:
            return 0

    def on_created(self, event):
        if not event.is_directory:
            self._record("CREATED", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._record("MODIFIED", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._record("MOVED", event.dest_path)

    def recent(self, n: int = 20) -> list[dict]:
        with self._lock:
            return list(self._recent)[:n]

# ── Disk Analysis ─────────────────────────────────────────────────────────────
class DiskAnalyzer:

    def __init__(self, logger: logging.Logger):
        self.logger = logger

    # ── Disk partitions ───────────────────────────────────────────────────────
    def partitions(self) -> list[dict]:
        results = []
        for part in psutil.disk_partitions(all=False):
            try:
                usage = psutil.disk_usage(part.mountpoint)
                results.append({
                    "device":     part.device,
                    "mountpoint": part.mountpoint,
                    "fstype":     part.fstype,
                    "total":      usage.total,
                    "used":       usage.used,
                    "free":       usage.free,
                    "percent":    usage.percent,
                })
            except PermissionError:
                pass
        return results

    # ── Top large folders ─────────────────────────────────────────────────────
    def large_folders(
        self,
        root: str,
        threshold_bytes: int = LARGE_FOLDER_THRESHOLD,
        depth: int = 4,
    ) -> list[tuple[int, str]]:
        """Return (size, path) for folders larger than threshold."""
        results: list[tuple[int, str]] = []

        def _walk(path: str, current_depth: int):
            if current_depth > depth:
                return
            try:
                total = 0
                with os.scandir(path) as it:
                    for entry in it:
                        try:
                            if entry.is_file(follow_symlinks=False):
                                total += entry.stat(follow_symlinks=False).st_size
                            elif entry.is_dir(follow_symlinks=False):
                                sub = _walk(entry.path, current_depth + 1)
                                if sub is not None:
                                    total += sub
                        except (PermissionError, OSError):
                            pass
                if total >= threshold_bytes:
                    results.append((total, path))
                return total
            except (PermissionError, OSError):
                return 0

        _walk(root, 0)
        results.sort(reverse=True)
        return results

    # ── Biggest individual files ──────────────────────────────────────────────
    def largest_files(self, root: str, top_n: int = 20) -> list[tuple[int, str]]:
        files: list[tuple[int, str]] = []
        for dirpath, _, filenames in os.walk(root, followlinks=False):
            for fn in filenames:
                fp = os.path.join(dirpath, fn)
                try:
                    sz = os.path.getsize(fp)
                    files.append((sz, fp))
                except OSError:
                    pass
        files.sort(reverse=True)
        return files[:top_n]

    # ── Temp / cache size estimate ────────────────────────────────────────────
    def temp_sizes(self) -> dict[str, int]:
        results = {}
        for label, paths in CLEANUP_TARGETS.items():
            total = 0
            for p in paths:
                if p and os.path.isdir(p):
                    for dirpath, _, fns in os.walk(p, followlinks=False):
                        for fn in fns:
                            try:
                                total += os.path.getsize(os.path.join(dirpath, fn))
                            except OSError:
                                pass
            if total:
                results[label] = total
        return dict(sorted(results.items(), key=lambda x: x[1], reverse=True))

# ── System Health ─────────────────────────────────────────────────────────────
class SystemHealth:

    @staticmethod
    def snapshot() -> dict:
        cpu   = psutil.cpu_percent(interval=0.5)
        mem   = psutil.virtual_memory()
        swap  = psutil.swap_memory()
        net   = psutil.net_io_counters()
        temps = {}
        try:
            sensor_data = psutil.sensors_temperatures()
            if sensor_data:
                for name, entries in sensor_data.items():
                    temps[name] = max(e.current for e in entries)
        except AttributeError:
            pass
        return {
            "timestamp":     datetime.now().isoformat(),
            "cpu_pct":       cpu,
            "mem_total":     mem.total,
            "mem_used":      mem.used,
            "mem_pct":       mem.percent,
            "swap_total":    swap.total,
            "swap_used":     swap.used,
            "swap_pct":      swap.percent,
            "net_bytes_sent": net.bytes_sent,
            "net_bytes_recv": net.bytes_recv,
            "temperatures":  temps,
        }

    @staticmethod
    def top_processes(n: int = 10) -> list[dict]:
        procs = []
        for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_info"]):
            try:
                procs.append({
                    "pid":  p.info["pid"],
                    "name": p.info["name"],
                    "cpu":  p.info["cpu_percent"],
                    "mem":  p.info["memory_info"].rss if p.info["memory_info"] else 0,
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        procs.sort(key=lambda x: x["mem"], reverse=True)
        return procs[:n]

# ── Process Disk Profiler ─────────────────────────────────────────────────────
class ProcessDiskProfiler:
    """
    Profiles which running processes are consuming the most disk space by:
      1. Mapping open file handles -> bytes on disk (live I/O footprint)
      2. Tracking cumulative I/O read+write bytes since process start
      3. Reporting executable binary sizes grouped by process name
      4. Attributing recently created files to their responsible processes
    """

    def __init__(self, logger: logging.Logger):
        self.logger = logger
        self._io_prev: dict[int, int] = {}

    # ─── Open-file disk footprint ─────────────────────────────────────────────
    def open_file_footprint(self, top_n: int = 20) -> list[dict]:
        """Sum on-disk size of all open files per process. Top disk consumers."""
        proc_map: dict[int, dict] = {}
        seen_paths: set = set()

        for proc in psutil.process_iter(["pid", "name", "username", "exe"]):
            try:
                pid  = proc.info["pid"]
                name = proc.info["name"] or "unknown"
                user = proc.info["username"] or ""
                total_bytes = 0
                file_count  = 0
                open_files  = []

                try:
                    for f in proc.open_files():
                        if f.path in seen_paths:
                            continue
                        seen_paths.add(f.path)
                        try:
                            sz = os.path.getsize(f.path)
                            total_bytes += sz
                            file_count  += 1
                            open_files.append({"path": f.path, "size": sz})
                        except OSError:
                            pass
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    pass

                if total_bytes > 0:
                    proc_map[pid] = {
                        "pid":        pid,
                        "name":       name,
                        "user":       user,
                        "open_bytes": total_bytes,
                        "file_count": file_count,
                        "top_files":  sorted(open_files, key=lambda x: x["size"], reverse=True)[:5],
                    }
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        return sorted(proc_map.values(), key=lambda x: x["open_bytes"], reverse=True)[:top_n]

    # ─── Cumulative I/O bytes ─────────────────────────────────────────────────
    def io_usage(self, top_n: int = 20) -> list[dict]:
        """Processes ranked by total lifetime write bytes (disk writes are space consumers)."""
        results = []
        for proc in psutil.process_iter(["pid", "name", "username"]):
            try:
                pid  = proc.info["pid"]
                name = proc.info["name"] or "unknown"
                user = proc.info["username"] or ""
                try:
                    io = proc.io_counters()
                    total_io    = io.read_bytes + io.write_bytes
                    prev        = self._io_prev.get(pid, total_io)
                    rate        = max(0, total_io - prev)
                    self._io_prev[pid] = total_io
                    results.append({
                        "pid":         pid,
                        "name":        name,
                        "user":        user,
                        "read_bytes":  io.read_bytes,
                        "write_bytes": io.write_bytes,
                        "total_io":    total_io,
                        "rate":        rate,
                    })
                except (psutil.AccessDenied, AttributeError):
                    pass
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        results.sort(key=lambda x: x["write_bytes"], reverse=True)
        return results[:top_n]

    # ─── Executable binary sizes ──────────────────────────────────────────────
    def exe_sizes(self, top_n: int = 20) -> list[dict]:
        """On-disk size of each unique running executable, grouped by binary path."""
        exe_map: dict[str, dict] = {}
        for proc in psutil.process_iter(["pid", "name", "exe", "username"]):
            try:
                exe = proc.info.get("exe") or ""
                if not exe or not os.path.isfile(exe):
                    continue
                if exe not in exe_map:
                    try:
                        sz = os.path.getsize(exe)
                    except OSError:
                        sz = 0
                    exe_map[exe] = {
                        "exe":  exe,
                        "name": proc.info["name"] or os.path.basename(exe),
                        "size": sz,
                        "pids": [],
                        "user": proc.info["username"] or "",
                    }
                exe_map[exe]["pids"].append(proc.info["pid"])
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        return sorted(exe_map.values(), key=lambda x: x["size"], reverse=True)[:top_n]

    # ─── File-watcher attribution ─────────────────────────────────────────────
    def attribute_new_files(self, new_files: list[dict], top_n: int = 15) -> list[dict]:
        """
        Cross-reference recently created/modified files with running processes
        that currently have those paths open. Groups contributions by process.
        """
        path_to_proc: dict[str, str] = {}
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                for f in proc.open_files():
                    path_to_proc[f.path] = f"{proc.info['name']} (PID {proc.info['pid']})"
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

        contrib: dict[str, dict] = defaultdict(lambda: {"files": 0, "bytes": 0, "paths": []})
        unattr_bytes = 0
        unattr_files = 0

        for entry in new_files:
            path = entry.get("path", "")
            sz   = entry.get("size", 0)
            proc_name = path_to_proc.get(path)
            if proc_name:
                contrib[proc_name]["files"] += 1
                contrib[proc_name]["bytes"] += sz
                if len(contrib[proc_name]["paths"]) < 3:
                    contrib[proc_name]["paths"].append(path)
            else:
                # fall back: match by parent directory
                matched = False
                for open_path, pname in path_to_proc.items():
                    if os.path.dirname(path) == os.path.dirname(open_path):
                        contrib[pname]["files"] += 1
                        contrib[pname]["bytes"] += sz
                        matched = True
                        break
                if not matched:
                    unattr_bytes += sz
                    unattr_files += 1

        results = [
            {"process": k, **v}
            for k, v in sorted(contrib.items(), key=lambda x: x[1]["bytes"], reverse=True)
        ]
        if unattr_files:
            results.append({
                "process": "⟨unattributed⟩",
                "files":   unattr_files,
                "bytes":   unattr_bytes,
                "paths":   [],
            })
        return results[:top_n]


# ── Trend Tracker ─────────────────────────────────────────────────────────────
class TrendTracker:
    """Records periodic disk snapshots and flags spikes."""

    def __init__(self, spike_pct: float = 2.0):
        self.history : deque[dict] = deque(maxlen=1440)  # ~24h at 1-min interval
        self.spike_pct = spike_pct
        self._alerts: list[str] = []

    def record(self, partitions: list[dict]):
        entry = {
            "time": datetime.now().isoformat(),
            "parts": {p["mountpoint"]: p["used"] for p in partitions},
        }
        if self.history:
            prev = self.history[-1]["parts"]
            for mount, used in entry["parts"].items():
                if mount in prev and prev[mount]:
                    growth = (used - prev[mount]) / prev[mount] * 100
                    if growth >= self.spike_pct:
                        msg = (
                            f"[SPIKE] {mount}: grew {growth:.1f}% "
                            f"({fmt_size(prev[mount])} → {fmt_size(used)})"
                        )
                        self._alerts.append(msg)
                        console.print(f"\n[bold red]{msg}[/bold red]")
        self.history.append(entry)

    def alerts(self) -> list[str]:
        return list(self._alerts)

    def growth_summary(self) -> list[dict]:
        if len(self.history) < 2:
            return []
        first, last = self.history[0], self.history[-1]
        results = []
        for mount in last["parts"]:
            if mount in first["parts"]:
                delta = last["parts"][mount] - first["parts"][mount]
                results.append({"mount": mount, "delta": delta})
        return sorted(results, key=lambda x: x["delta"], reverse=True)

# ── Safe Cleaner ──────────────────────────────────────────────────────────────
class SafeCleaner:

    def __init__(self, logger: logging.Logger, dry_run: bool = True):
        self.logger  = logger
        self.dry_run = dry_run

    def _remove_tree(self, path: str) -> int:
        """Delete all files inside path (not the dir itself). Returns bytes freed."""
        freed = 0
        for root, dirs, files in os.walk(path, topdown=False):
            for fn in files:
                fp = os.path.join(root, fn)
                try:
                    freed += os.path.getsize(fp)
                    if not self.dry_run:
                        os.remove(fp)
                except (OSError, PermissionError):
                    pass
            for dn in dirs:
                dp = os.path.join(root, dn)
                try:
                    if not self.dry_run:
                        os.rmdir(dp)
                except OSError:
                    pass
        return freed

    def clean_targets(self, selected: list[str]) -> dict[str, int]:
        report: dict[str, int] = {}
        for label in selected:
            paths = CLEANUP_TARGETS.get(label, [])
            freed = 0
            for p in paths:
                if p and os.path.isdir(p):
                    freed += self._remove_tree(p)
                    action = "Would free" if self.dry_run else "Freed"
                    self.logger.info(f"{action} from {p}: {fmt_size(freed)}")
            report[label] = freed
        return report

    def find_old_files(
        self,
        path: str,
        days: int = 30,
        extensions: Optional[list[str]] = None,
    ) -> list[tuple[str, int, float]]:
        """Find files older than `days` days."""
        cutoff = time.time() - days * 86400
        results = []
        for dirpath, _, filenames in os.walk(path, followlinks=False):
            for fn in filenames:
                if extensions and not any(fn.endswith(e) for e in extensions):
                    continue
                fp = os.path.join(dirpath, fn)
                try:
                    st = os.stat(fp)
                    if st.st_mtime < cutoff:
                        results.append((fp, st.st_size, st.st_mtime))
                except OSError:
                    pass
        return sorted(results, key=lambda x: x[1], reverse=True)

# ── Report Generator ──────────────────────────────────────────────────────────
class ReportGenerator:

    def __init__(self, logger: logging.Logger):
        self.logger = logger

    def generate(
        self,
        health: dict,
        partitions: list[dict],
        large_folders: list[tuple[int, str]],
        temp_sizes: dict[str, int],
        new_files: list[dict],
        trends: TrendTracker,
        out_path: Optional[Path] = None,
    ) -> Path:
        if out_path is None:
            out_path = LOG_DIR / f"report_{datetime.now():%Y%m%d_%H%M%S}.json"

        data = {
            "generated":    datetime.now().isoformat(),
            "health":       health,
            "partitions":   partitions,
            "large_folders": [{"size": s, "path": p} for s, p in large_folders[:50]],
            "temp_sizes":   temp_sizes,
            "recent_files": new_files[:200],
            "alerts":       trends.alerts(),
            "growth":       trends.growth_summary(),
        }
        out_path.write_text(json.dumps(data, indent=2))
        self.logger.info(f"Report saved: {out_path}")
        return out_path

# ── Rich UI helpers ───────────────────────────────────────────────────────────
def make_health_panel(h: dict) -> Panel:
    lines = [
        f"[bold]CPU:[/bold]  {h['cpu_pct']:5.1f}%  {_bar(h['cpu_pct'])}",
        f"[bold]RAM:[/bold]  {h['mem_pct']:5.1f}%  {_bar(h['mem_pct'])}  "
        f"({fmt_size(h['mem_used'])} / {fmt_size(h['mem_total'])})",
        f"[bold]Swap:[/bold] {h['swap_pct']:5.1f}%  {_bar(h['swap_pct'])}",
    ]
    if h.get("temperatures"):
        lines.append("")
        for name, t in h["temperatures"].items():
            lines.append(f"[bold]{name}:[/bold] {t:.1f}°C")
    return Panel("\n".join(lines), title="[cyan]System Health[/cyan]", border_style="cyan")

def _bar(pct: float, width: int = 20) -> str:
    fill  = int(pct / 100 * width)
    color = "red" if pct > 90 else "yellow" if pct > 75 else "green"
    return f"[{color}]{'█' * fill}{'░' * (width - fill)}[/{color}]"

def make_disk_table(partitions: list[dict]) -> Table:
    t = Table(title="Disk Partitions", border_style="blue", show_lines=True)
    t.add_column("Device",     style="cyan")
    t.add_column("Mount",      style="magenta")
    t.add_column("FS",         style="dim")
    t.add_column("Total",      justify="right")
    t.add_column("Used",       justify="right")
    t.add_column("Free",       justify="right")
    t.add_column("Usage",      justify="right")
    t.add_column("Bar",        min_width=22)
    for p in partitions:
        pct   = p["percent"]
        color = "red" if pct > CRITICAL_DISK_THRESHOLD else "yellow" if pct > WARNING_DISK_THRESHOLD else "green"
        t.add_row(
            p["device"], p["mountpoint"], p["fstype"],
            fmt_size(p["total"]), fmt_size(p["used"]), fmt_size(p["free"]),
            f"[{color}]{pct:.1f}%[/{color}]",
            _bar(pct),
        )
    return t

def make_folder_table(folders: list[tuple[int, str]], top: int = 20) -> Table:
    t = Table(title=f"Top {top} Large Folders (> 1 GB)", border_style="magenta", show_lines=True)
    t.add_column("#",    style="dim", width=4)
    t.add_column("Size", justify="right", style="bold yellow")
    t.add_column("Path", style="cyan")
    for i, (sz, path) in enumerate(folders[:top], 1):
        t.add_row(str(i), fmt_size(sz), path)
    return t

def make_recent_table(files: list[dict], n: int = 15) -> Table:
    t = Table(title=f"Recent File Activity (last {n})", border_style="green", show_lines=True)
    t.add_column("Time",   style="dim", width=20)
    t.add_column("Event",  width=10)
    t.add_column("Size",   justify="right", width=10)
    t.add_column("Path",   style="cyan")
    colors = {"CREATED": "green", "MODIFIED": "yellow", "MOVED": "blue"}
    for f in files[:n]:
        c = colors.get(f["type"], "white")
        t.add_row(
            f["time"][11:19],
            f"[{c}]{f['type']}[/{c}]",
            fmt_size(f["size"]),
            f["path"],
        )
    return t

def make_temp_table(temp_sizes: dict[str, int]) -> Table:
    t = Table(title="Temp / Cache Sizes", border_style="yellow", show_lines=True)
    t.add_column("Category",   style="yellow")
    t.add_column("Size",       justify="right", style="bold")
    for label, sz in temp_sizes.items():
        t.add_row(label, fmt_size(sz))
    return t


# ── Process Disk Usage Tables ─────────────────────────────────────────────────
def make_proc_footprint_table(procs: list[dict], top: int = 12) -> Table:
    t = Table(title="[bold red]Processes by Open-File Disk Footprint[/bold red]",
              border_style="red", show_lines=True)
    t.add_column("#",         style="dim",       width=4)
    t.add_column("PID",       justify="right",   width=7)
    t.add_column("Process",   style="bold cyan", min_width=18)
    t.add_column("User",      style="dim",       min_width=10)
    t.add_column("Files",     justify="right",   width=7)
    t.add_column("Disk Used", justify="right",   style="bold yellow")
    t.add_column("Bar",       min_width=20)
    t.add_column("Largest Open File", style="dim", min_width=30)
    max_bytes = procs[0]["open_bytes"] if procs else 1
    for i, p in enumerate(procs[:top], 1):
        pct   = p["open_bytes"] / max_bytes * 100
        color = "red" if pct > 66 else "yellow" if pct > 33 else "green"
        top_f = p["top_files"][0]["path"] if p.get("top_files") else "-"
        if len(top_f) > 40:
            top_f = "..." + top_f[-38:]
        fill  = int(pct / 5)
        t.add_row(str(i), str(p["pid"]), p["name"], p["user"] or "-",
                  str(p["file_count"]), fmt_size(p["open_bytes"]),
                  f"[{color}]{'|' * fill}{'.' * (20 - fill)}[/{color}]", top_f)
    return t


def make_io_table(procs: list[dict], top: int = 12) -> Table:
    t = Table(title="[bold magenta]Processes by Cumulative Disk Writes[/bold magenta]",
              border_style="magenta", show_lines=True)
    t.add_column("#",         style="dim",       width=4)
    t.add_column("PID",       justify="right",   width=7)
    t.add_column("Process",   style="bold cyan", min_width=18)
    t.add_column("User",      style="dim",       min_width=10)
    t.add_column("Read",      justify="right",   style="blue")
    t.add_column("Written",   justify="right",   style="bold red")
    t.add_column("Total I/O", justify="right",   style="yellow")
    t.add_column("Rate/tick", justify="right",   style="dim")
    max_w = procs[0]["write_bytes"] if procs else 1
    for i, p in enumerate(procs[:top], 1):
        pct   = p["write_bytes"] / max_w * 100 if max_w else 0
        color = "red" if pct > 66 else "yellow" if pct > 33 else "green"
        t.add_row(str(i), str(p["pid"]), p["name"], p["user"] or "-",
                  fmt_size(p["read_bytes"]),
                  f"[bold {color}]{fmt_size(p['write_bytes'])}[/bold {color}]",
                  fmt_size(p["total_io"]),
                  fmt_size(p["rate"]) + "/s")
    return t


def make_exe_size_table(procs: list[dict], top: int = 12) -> Table:
    t = Table(title="[bold blue]Running Executables by Binary Size[/bold blue]",
              border_style="blue", show_lines=True)
    t.add_column("#",        style="dim",       width=4)
    t.add_column("Process",  style="bold cyan", min_width=18)
    t.add_column("User",     style="dim",       min_width=10)
    t.add_column("PIDs",     justify="right",   width=6)
    t.add_column("Exe Size", justify="right",   style="bold yellow")
    t.add_column("Executable Path", style="dim", min_width=35)
    for i, p in enumerate(procs[:top], 1):
        exe = p["exe"]
        if len(exe) > 50:
            exe = "..." + exe[-48:]
        t.add_row(str(i), p["name"], p["user"] or "-",
                  str(len(p["pids"])), fmt_size(p["size"]), exe)
    return t


def make_attribution_table(attrs: list[dict]) -> Table:
    t = Table(title="[bold green]New File Attribution -- Process vs Bytes Written[/bold green]",
              border_style="green", show_lines=True)
    t.add_column("Process",       style="bold cyan", min_width=28)
    t.add_column("Files Written", justify="right",   width=14)
    t.add_column("Bytes Written", justify="right",   style="bold yellow")
    t.add_column("Sample Path",   style="dim",       min_width=35)
    for a in attrs:
        sample = a["paths"][0] if a.get("paths") else "-"
        if len(sample) > 45:
            sample = "..." + sample[-43:]
        t.add_row(a["process"], str(a["files"]), fmt_size(a["bytes"]), sample)
    return t


def make_proc_summary_panel(footprint: list[dict], io_data: list[dict], attrs: list[dict]) -> Panel:
    lines = []
    if footprint:
        top = footprint[0]
        lines.append(
            f"[bold]Top Open-File Consumer:[/bold] [cyan]{top['name']}[/cyan]"
            f" (PID {top['pid']}) -- [yellow]{fmt_size(top['open_bytes'])}[/yellow]"
            f" across {top['file_count']} files"
        )
    if io_data:
        top = io_data[0]
        lines.append(
            f"[bold]Top Disk Writer:[/bold] [cyan]{top['name']}[/cyan]"
            f" (PID {top['pid']}) -- [red]{fmt_size(top['write_bytes'])}[/red] written"
            f"  [dim](+{fmt_size(top['rate'])}/tick)[/dim]"
        )
    if attrs and attrs[0]["process"] != "<unattributed>":
        a = attrs[0]
        lines.append(
            f"[bold]New-File Culprit:[/bold] [cyan]{a['process']}[/cyan]"
            f" -- {a['files']} files / [yellow]{fmt_size(a['bytes'])}[/yellow]"
        )
    body = "\n".join(lines) if lines else "[dim]Gathering process data...[/dim]"
    return Panel(body, title="[red]Process Disk Impact[/red]", border_style="red")


# ── Interactive Cleanup Menu ──────────────────────────────────────────────────
def interactive_cleanup(analyzer: DiskAnalyzer, logger: logging.Logger):
    console.print(Panel("[bold yellow]Safe Cleanup Options[/bold yellow]", border_style="yellow"))
    temp_sizes = analyzer.temp_sizes()
    if not temp_sizes:
        console.print("[green]No temporary/cache folders found on this system.[/green]")
        return

    console.print(make_temp_table(temp_sizes))
    choices = list(temp_sizes.keys())
    console.print("\n[bold]Select categories to clean (comma-separated numbers, or 'all', or 'q' to quit):[/bold]")
    for i, label in enumerate(choices, 1):
        console.print(f"  {i}. {label}  ({fmt_size(temp_sizes[label])})")

    raw = input("\n> ").strip().lower()
    if raw == "q":
        return
    selected = choices if raw == "all" else [
        choices[int(x) - 1] for x in raw.split(",")
        if x.strip().isdigit() and 1 <= int(x.strip()) <= len(choices)
    ]
    if not selected:
        console.print("[red]No valid selection.[/red]")
        return

    dry_run_ans = input("\nDry-run first? (Y/n): ").strip().lower()
    dry_run = dry_run_ans != "n"

    cleaner = SafeCleaner(logger, dry_run=dry_run)
    report  = cleaner.clean_targets(selected)
    total   = sum(report.values())
    action  = "Would free" if dry_run else "Freed"
    console.print(f"\n[bold green]{action} a total of {fmt_size(total)}[/bold green]")
    for label, sz in report.items():
        console.print(f"  • {label}: {fmt_size(sz)}")

    if dry_run and total > 0:
        confirm = input("\nProceed with actual deletion? (y/N): ").strip().lower()
        if confirm == "y":
            cleaner.dry_run = False
            cleaner.clean_targets(selected)
            console.print("[bold green]Cleanup complete.[/bold green]")

# ── Main Monitor Loop ─────────────────────────────────────────────────────────
def run_monitor(args):
    logger   = setup_logger(args.verbose)
    analyzer = DiskAnalyzer(logger)
    health   = SystemHealth()
    trends   = TrendTracker(spike_pct=args.spike_threshold)
    reporter = ReportGenerator(logger)
    tracker  = NewFileTracker(logger)
    profiler = ProcessDiskProfiler(logger)   # process disk profiler

    # ── Start watchdog ────────────────────────────────────────────────────────
    observer = Observer()
    watch_paths = args.watch or (
        ["C:\\"] if sys.platform == "win32" else ["/tmp", "/var/tmp", os.path.expanduser("~")]
    )
    for wp in watch_paths:
        if os.path.exists(wp):
            try:
                observer.schedule(tracker, wp, recursive=True)
                console.print(f"[dim]Watching:[/dim] {wp}")
            except Exception as e:
                console.print(f"[yellow]Cannot watch {wp}: {e}[/yellow]")
    observer.start()

    interval        = args.interval
    report_interval = args.report_interval * 60  # convert minutes → seconds
    last_report     = time.time()

    console.print(
        Panel(
            f"[bold cyan]DiskGuard Pro v{VERSION}[/bold cyan]\n"
            f"Refresh: {interval}s  |  Report every: {args.report_interval}m  |  "
            f"Spike threshold: {args.spike_threshold}%\n"
            f"Press [bold]Ctrl+C[/bold] to open cleanup menu / exit",
            title="[green]Started[/green]",
            border_style="green",
        )
    )
    time.sleep(1)

    try:
        while True:
            os.system("cls" if sys.platform == "win32" else "clear")

            # ── Gather data ───────────────────────────────────────────────────
            h_snap      = health.snapshot()
            parts       = analyzer.partitions()
            trends.record(parts)

            # ── Process disk profiling (non-blocking best-effort) ─────────────
            try:
                proc_footprint = profiler.open_file_footprint(top_n=15)
                proc_io        = profiler.io_usage(top_n=15)
                proc_exe       = profiler.exe_sizes(top_n=12)
                proc_attrs     = profiler.attribute_new_files(tracker.recent(200))
            except Exception:
                proc_footprint = proc_io = proc_exe = proc_attrs = []

            # ── Disk alert ────────────────────────────────────────────────────
            for p in parts:
                if p["percent"] >= CRITICAL_DISK_THRESHOLD:
                    console.print(
                        f"[bold red blink]⚠ CRITICAL:[/bold red blink] "
                        f"{p['mountpoint']} is {p['percent']:.1f}% full!"
                    )
                elif p["percent"] >= WARNING_DISK_THRESHOLD:
                    console.print(
                        f"[bold yellow]⚠ WARNING:[/bold yellow] "
                        f"{p['mountpoint']} is {p['percent']:.1f}% full"
                    )

            # ── Print panels ──────────────────────────────────────────────────
            console.print(make_health_panel(h_snap))
            console.print(make_disk_table(parts))
            console.print(make_recent_table(tracker.recent(15)))

            # ── Process Disk Impact ────────────────────────────────────────────
            if proc_footprint or proc_io or proc_attrs:
                console.print(make_proc_summary_panel(proc_footprint, proc_io, proc_attrs))
            if proc_footprint:
                console.print(make_proc_footprint_table(proc_footprint))
            if proc_io:
                console.print(make_io_table(proc_io))

            if trends.growth_summary():
                gt = Table(title="Disk Growth Since Start", border_style="red")
                gt.add_column("Mount"); gt.add_column("Growth", justify="right")
                for g in trends.growth_summary():
                    color = "red" if g["delta"] > 0 else "green"
                    gt.add_row(g["mount"], f"[{color}]{fmt_size(abs(g['delta']))}[/{color}]")
                console.print(gt)

            # ── Auto report ───────────────────────────────────────────────────
            if args.report and (time.time() - last_report) >= report_interval:
                console.print("[dim]Generating report…[/dim]")
                large = analyzer.large_folders(
                    args.scan_root or (
                        "C:\\" if sys.platform == "win32" else "/"
                    ),
                    threshold_bytes=LARGE_FOLDER_THRESHOLD,
                )
                rp = reporter.generate(
                    h_snap, parts, large,
                    analyzer.temp_sizes(),
                    tracker.new_files, trends,
                )
                console.print(f"[green]Report:[/green] {rp}")
                last_report = time.time()

            console.print(
                f"\n[dim]Next refresh in {interval}s — "
                f"{datetime.now():%H:%M:%S} — "
                f"Files tracked: {len(tracker.new_files)}[/dim]"
            )
            time.sleep(interval)

    except KeyboardInterrupt:
        console.print("\n[bold]Options:[/bold]")
        console.print("  1. Open cleanup menu")
        console.print("  2. Scan for large folders")
        console.print("  3. Generate report now")
        console.print("  4. Show processes by memory / CPU")
        console.print("  5. Show processes by open-file disk footprint")
        console.print("  6. Show processes by cumulative disk writes")
        console.print("  7. Show running executables by size")
        console.print("  8. Show new-file attribution by process")
        console.print("  9. Exit")
        choice = input("> ").strip()

        if choice == "1":
            interactive_cleanup(analyzer, logger)
        elif choice == "2":
            root = input("Scan root (default /home or C:\\): ").strip() or (
                "C:\\" if sys.platform == "win32" else os.path.expanduser("~")
            )
            console.print("[dim]Scanning... this may take a moment.[/dim]")
            large = analyzer.large_folders(root)
            console.print(make_folder_table(large))
        elif choice == "3":
            root  = args.scan_root or ("C:\\" if sys.platform == "win32" else "/")
            large = analyzer.large_folders(root)
            rp    = reporter.generate(
                health.snapshot(), analyzer.partitions(), large,
                analyzer.temp_sizes(), tracker.new_files, trends,
            )
            console.print(f"[green]Report saved:[/green] {rp}")
        elif choice == "4":
            pt = Table(title="Top Processes by Memory & CPU", border_style="cyan", show_lines=True)
            pt.add_column("PID"); pt.add_column("Name"); pt.add_column("CPU%"); pt.add_column("RAM")
            for p in health.top_processes():
                pt.add_row(str(p["pid"]), p["name"], f"{p['cpu']:.1f}", fmt_size(p["mem"]))
            console.print(pt)
            input("\nPress Enter to continue...")
        elif choice == "5":
            console.print("[dim]Profiling open-file footprints...[/dim]")
            fp = profiler.open_file_footprint(top_n=20)
            if fp:
                console.print(make_proc_footprint_table(fp, top=20))
                console.print("\n[bold]Top 5 breakdown:[/bold]")
                for p in fp[:5]:
                    console.print(f"  [cyan]{p['name']}[/cyan] (PID {p['pid']}):")
                    for f in p.get("top_files", [])[:3]:
                        console.print(f"    {fmt_size(f['size']):>12}  {f['path']}")
            else:
                console.print("[yellow]No open-file data (may need elevated privileges).[/yellow]")
            input("\nPress Enter to continue...")
        elif choice == "6":
            console.print("[dim]Profiling disk I/O usage...[/dim]")
            io = profiler.io_usage(top_n=20)
            if io:
                console.print(make_io_table(io, top=20))
            else:
                console.print("[yellow]No I/O data available.[/yellow]")
            input("\nPress Enter to continue...")
        elif choice == "7":
            console.print("[dim]Profiling executable sizes...[/dim]")
            exes = profiler.exe_sizes(top_n=20)
            if exes:
                console.print(make_exe_size_table(exes, top=20))
            else:
                console.print("[yellow]No executable data available.[/yellow]")
            input("\nPress Enter to continue...")
        elif choice == "8":
            console.print("[dim]Attributing recent files to processes...[/dim]")
            attrs = profiler.attribute_new_files(tracker.new_files)
            if attrs:
                console.print(make_attribution_table(attrs))
            else:
                console.print("[yellow]No file events tracked yet (files appear after monitoring begins).[/yellow]")
            input("\nPress Enter to continue...")
        else:
            pass

    finally:
        observer.stop()
        observer.join()
        console.print("[bold green]DiskGuard stopped.[/bold green]")

# ── Argument Parser ───────────────────────────────────────────────────────────
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="DiskGuard Pro — System monitoring & disk management utility",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic monitoring (refresh every 30 s)
  python disk_monitor.py

  # Watch specific paths, generate reports every 10 min
  python disk_monitor.py --watch /tmp ~/Downloads --report --report-interval 10

  # Verbose with 5% spike alert threshold
  python disk_monitor.py --verbose --spike-threshold 5

  # Scan a folder for large sub-folders
  python disk_monitor.py --scan-only ~/Documents

  # Interactive cleanup menu only
  python disk_monitor.py --cleanup-only
        """,
    )
    p.add_argument("--interval",          type=int,   default=10,
                   help="Refresh interval in seconds (default: 10)")
    p.add_argument("--watch",             nargs="+",  metavar="PATH",
                   help="Paths to watch for new files (default: system temp dirs)")
    p.add_argument("--scan-root",         metavar="PATH",
                   help="Root path for large-folder scan")
    p.add_argument("--report",            action="store_true",
                   help="Enable periodic JSON reports")
    p.add_argument("--report-interval",   type=int,   default=60,
                   help="Minutes between reports (default: 60)")
    p.add_argument("--spike-threshold",   type=float, default=2.0,
                   help="Disk growth %% to trigger spike alert (default: 2.0)")
    p.add_argument("--verbose",           action="store_true",
                   help="Enable debug logging")
    p.add_argument("--scan-only",         metavar="PATH",
                   help="Just scan PATH for large folders and exit")
    p.add_argument("--cleanup-only",      action="store_true",
                   help="Open interactive cleanup menu and exit")
    return p

# ── Entry Point ───────────────────────────────────────────────────────────────
def main():
    parser = build_parser()
    args   = parser.parse_args()
    logger = setup_logger(args.verbose)

    if args.scan_only:
        console.print(f"[dim]Scanning {args.scan_only}…[/dim]")
        analyzer = DiskAnalyzer(logger)
        folders  = analyzer.large_folders(args.scan_only)
        if folders:
            console.print(make_folder_table(folders))
        else:
            console.print("[green]No folders larger than 1 GB found.[/green]")
        return

    if args.cleanup_only:
        interactive_cleanup(DiskAnalyzer(logger), logger)
        return

    run_monitor(args)

if __name__ == "__main__":
    main()
