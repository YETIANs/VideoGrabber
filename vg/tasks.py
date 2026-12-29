#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""任务状态、并发锁、取消标志与 ffmpeg 进度运行器 / Task state & locks."""
import os
import re
import subprocess
import threading

from .helpers import _explain_error

TASKS = {}


LOCK = threading.Lock()


AUTO_LOCK = threading.Lock()


COOKIE_LOCK = threading.Lock()


PROC_LOCK = threading.Lock()


TASK_SEM = threading.Semaphore(2)   # 同时最多跑 2 个 ffmpeg 任务，多了打满 CPU


DL_SEM = threading.Semaphore(3)     # 下载是 IO 密集型，可以比转码多几个


PROCS = {}          # tid -> Popen，用于中途取消


CANCELLED = set()   # 被用户取消的 tid


class _TaskCancelled(Exception):
    """用于中止 yt-dlp 下载 / Sentinel to abort yt-dlp hook."""


def set_task(tid, **kw):
    with LOCK:
        TASKS.setdefault(tid, {}).update(kw)
        # 任务记录不清会一直涨，超量就把已结束的丢掉
        if len(TASKS) > 300:
            for k in [k for k, v in TASKS.items()
                      if v.get("state") in ("done", "error")]:
                TASKS.pop(k, None)
                if len(TASKS) <= 200:
                    break


def _reg_proc(tid, proc):
    with PROC_LOCK:
        PROCS[tid] = proc


def _pop_proc(tid):
    with PROC_LOCK:
        return PROCS.pop(tid, None)


def _is_cancelled(tid):
    with PROC_LOCK:
        return tid in CANCELLED


def _consume_cancelled(tid):
    with PROC_LOCK:
        if tid in CANCELLED:
            CANCELLED.discard(tid)
            return True
        return False


def _kill_task(tid):
    """杀掉正在跑的任务进程，或标记 yt-dlp 任务取消 / Kill proc or flag task cancelled."""
    with PROC_LOCK:
        p = PROCS.get(tid)
        if p and p.poll() is None:
            CANCELLED.add(tid)
            try:
                p.kill()
                return True
            except Exception:
                return False
    # 没有子进程句柄时（如 yt-dlp 下载或排队中），打取消标记 / Flag non-Popen task
    with LOCK:
        t = TASKS.get(tid)
        active = bool(t and t.get("state") not in ("done", "error"))
    if active:
        with PROC_LOCK:
            CANCELLED.add(tid)
        return True
    return False


def _cleanup_partial(path):
    """失败或取消时删掉半成品输出 / Remove partial output file on error/cancel."""
    if path and os.path.isfile(path):
        try:
            os.remove(path)
        except OSError:
            pass


def _clean_parts(parts):
    """临时目录空了就删掉，别在下载目录留一个空文件夹。"""
    try:
        if os.path.isdir(parts) and not os.listdir(parts):
            os.rmdir(parts)
    except Exception:
        pass


def _fail(tid, err):
    """统一的失败处理：能给中文说明就给，给不出才显示原文。"""
    raw = str(err)
    set_task(tid, state="error", stage=(_explain_error(raw) or raw)[:200], progress=100)


def _run_ffmpeg_with_progress(tid, cmd, total, pct_from, pct_span, timeout=1800):
    """运行 ffmpeg 并解析进度，带超时防卡死 / Run ffmpeg with progress and timeout."""
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, text=True,
                            encoding="utf-8", errors="replace")
    _reg_proc(tid, proc)
    timed_out = threading.Event()

    def _on_timeout():
        timed_out.set()
        try:
            proc.kill()
        except Exception:
            pass

    timer = threading.Timer(timeout, _on_timeout)
    timer.daemon = True
    timer.start()
    pct = pct_from
    try:
        for line in proc.stderr:
            m = re.search(r"time=(\d+):(\d+):(\d+\.?\d*)", line)
            if m and total:
                sec = int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3))
                pct = max(pct, min(pct_from + pct_span, pct_from + int(sec / total * pct_span)))
                set_task(tid, progress=pct)
        proc.wait()
    finally:
        timer.cancel()
        _pop_proc(tid)
    if _consume_cancelled(tid):
        raise RuntimeError("已取消")
    if timed_out.is_set():
        raise RuntimeError(f"处理超时（超过 {timeout // 60} 分钟），已自动中止")
    return proc

