#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""URL 归一化、Cookie 合并、解析分类与错误说明 / Pure helper utilities."""
import hashlib
import os
import re
import time
import urllib.parse

from .constants import (
    _BARE_RE, _URL_RE, IMG_LINK_EXTS, MIN_KBPS_BY_HEIGHT,
    OUTPUT_FILE_EXTS, QN_LABEL, SALT_INNER, SALT_OUTER, UA,
)

def _clean_field(v):
    """Netscape 格式用 tab 分隔、换行分行，字段里必须去掉这些，
    否则可以伪造出额外的 cookie 行。"""
    return (v or "").replace("\t", "").replace("\r", "").replace("\n", "")


def _chrome_cookies_to_netscape(items):
    """浏览器扩展传来的 cookie 数组 → Netscape 格式。"""
    lines = ["# Netscape HTTP Cookie File"]
    for c in items:
        domain = _clean_field(c.get("domain")).strip()
        name = _clean_field(c.get("name")).strip()
        if not domain or not name:
            continue
        exp = c.get("expirationDate")
        try:
            exp = int(float(exp)) if exp else 9999999999
        except (TypeError, ValueError):
            exp = 9999999999
        lines.append("\t".join([
            domain,
            "FALSE" if c.get("hostOnly") else "TRUE",
            _clean_field(c.get("path")) or "/",
            "TRUE" if c.get("secure") else "FALSE",
            str(exp), name, _clean_field(c.get("value")),
        ]))
    return "\n".join(lines) + "\n"


def _valid_cookie_text(text):
    if "Netscape HTTP Cookie File" in text[:200]:
        return True
    for line in text.splitlines():
        if line.strip() and not line.startswith("#") and line.count("\t") >= 6:
            return True
    return False


def _merge_cookie_text(old, new):
    """把新导出的 cookie 合并进已有文件，同 (域名,路径,名) 覆盖，其余保留。
    这样可以一个平台一个平台地导，不用自己拼文件。"""
    def parse(text):
        rows = {}
        for line in (text or "").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split("\t")
            if len(parts) >= 7:
                rows[(parts[0], parts[2], parts[5])] = s
        return rows

    merged = parse(old)
    merged.update(parse(new))
    lines = ["# Netscape HTTP Cookie File"]
    lines += [merged[k] for k in merged]
    return "\n".join(lines) + "\n"


def _cookies_to_netscape(cookies):
    lines = ["# Netscape HTTP Cookie File"]
    for c in cookies:
        domain = _clean_field(c.get("domain")).strip()
        name = _clean_field(c.get("name")).strip()
        if not domain or not name:
            continue
        expires = int(c.get("expires") or 0)
        if expires <= 0:
            expires = 9999999999
        lines.append("\t".join([
            domain,
            "TRUE" if domain.startswith(".") else "FALSE",
            _clean_field(c.get("path")) or "/",
            "TRUE" if c.get("secure") else "FALSE",
            str(expires), name, _clean_field(c.get("value")),
        ]))
    return "\n".join(lines) + "\n"


def make_sign(s, now_ms=None):
    if now_ms is None:
        now_ms = int(time.time() * 1000)
    tag = f"{now_ms & 0xFF:02x}"
    inner = hashlib.md5((s + tag + "C" + SALT_INNER).encode()).hexdigest()
    outer = hashlib.sha256((SALT_OUTER + inner + SALT_INNER).encode()).hexdigest()
    return "xtdo_" + tag + outer[16:]


def enc(s):
    return urllib.parse.quote(s, safe="!'()*-._~")


def _normalize_url(u):
    """统一域名（twitter.com → x.com），让 x.com 的 cookie 能命中 / Normalize X host."""
    try:
        p = urllib.parse.urlparse(u)
    except Exception:
        return u
    host = (p.hostname or "").lower()
    if host in ("twitter.com", "www.twitter.com", "mobile.twitter.com",
                "mobile.x.com", "www.x.com"):
        netloc = "x.com" + (f":{p.port}" if p.port else "")
        return urllib.parse.urlunparse(p._replace(netloc=netloc))
    return u


def extract_url(raw):
    """返回 (归一化链接 or None, 是否做过提取)。"""
    s = (raw or "").replace("\u200b", "").replace("\ufeff", "").strip()
    m = _URL_RE.search(s)
    if m:
        u = _normalize_url(m.group(0).rstrip(".,;:!?"))
        return u, u != s
    m = _BARE_RE.search(s)
    if m:
        u = _normalize_url("https://" + m.group(0).rstrip(".,;:!?"))
        return u, True
    return None, False


def split_images(links):
    """把图片链接从一堆直链里挑出来。

    小红书图文、快手图集、Pixiv 这类返回的全是图片，
    如果直接塞进 classify() 会被当成视频流，下载下来是个 .mp4 后缀的图片。
    """
    imgs, rest = [], []
    for u in links:
        p = u.split("?")[0].split("#")[0].lower()
        if p.endswith(IMG_LINK_EXTS):
            imgs.append({"url": u, "label": "图片", "qn": 0})
        else:
            rest.append(u)
    return imgs, rest


def classify(links):
    videos, audios, mp4s = [], [], []
    for u in links:
        path = u.split("?")[0]
        if path.endswith(".mp4"):
            mp4s.append({"url": u, "label": "单文件", "qn": 0})
            continue
        m = re.search(r"-(\d+)\.m4s$", path)
        qn = int(m.group(1)) if m else 0
        item = {"url": u, "qn": qn, "label": QN_LABEL.get(qn, str(qn) if qn else "流")}
        if qn >= 30200:
            audios.append(item)
        elif path.endswith((".mp3", ".m4a")):
            audios.append(item)
        else:
            videos.append(item)
    videos.sort(key=lambda x: -x["qn"])
    audios.sort(key=lambda x: -x["qn"])
    return videos, audios, mp4s


def cdn_headers(url):
    host = (urllib.parse.urlparse(url).netloc or "").lower()
    if "bilivideo" in host or "bilibili" in host:
        ref = "https://www.bilibili.com/"
    elif "douyin" in host or "bytecdn" in host or "zjcdn" in host:
        ref = "https://www.douyin.com/"
    else:
        ref = f"https://{host}/"
    return {"User-Agent": UA, "Referer": ref, "Accept": "*/*",
            "Accept-Language": "zh-CN,zh;q=0.9", "Origin": ref.rstrip("/")}


def _explain_error(msg):
    """把 ffmpeg 的英文报错翻成人话，翻不了就返回 None。"""
    m = (msg or "").lower()
    if "no such file" in m or "cannot open" in m:
        return "找不到源文件，可能已经被删掉了"
    if "moov atom not found" in m or "invalid data" in m:
        return "视频文件损坏或没下载完整，读不出来"
    if "no space left" in m:
        return "磁盘空间不足，清理一下再试"
    if "does not contain any stream" in m or "no video" in m:
        return "这个文件里没有视频画面，没法压缩"
    if "permission denied" in m:
        return "文件被占用，关掉正在播放它的程序再试"
    if "unknown encoder" in m or "encoder not found" in m:
        return "当前 ffmpeg 缺少需要的编码器，换个压缩方式试试"
    if "invalid argument" in m:
        return "参数不合法，检查一下分辨率和帧率"
    if "certificate_verify" in m or "ssl" in m:
        return "证书校验失败，可能是网络代理或防火墙拦了，换条网络试试"
    if "timed out" in m or "timeout" in m:
        return "连接超时，服务器没响应，稍后再试"
    if "name or service not known" in m or "getaddrinfo" in m or "nodename" in m:
        return "域名解析失败，检查一下网络"
    if "connection refused" in m or "connection reset" in m:
        return "连接被拒绝或中断，链接可能失效了"
    if "404" in m or "not found" in m:
        return "文件不存在，链接可能已经过期"
    if "403" in m or "forbidden" in m:
        return "服务器拒绝访问（403），这个链接可能需要 cookie 或已失效"
    return None


def _min_video_kbps(height, fps=30):
    """按目标分辨率和帧率算出可接受的最低视频码率。"""
    try:
        h = int(height or 720)
    except (TypeError, ValueError):
        h = 720
    pick = 8000
    for th in sorted(MIN_KBPS_BY_HEIGHT):
        if h <= th:
            pick = MIN_KBPS_BY_HEIGHT[th]
            break
    # 高帧率需要更多码率，但不必线性放大
    try:
        f = float(fps or 30)
        if f > 30:
            pick = int(pick * (f / 30) ** 0.7)
    except (TypeError, ValueError):
        pass
    return pick


def _pick_newest_media(folder):
    cands = []
    for root_dir, _dirs, files in os.walk(folder):
        for fn in files:
            low = fn.lower()
            if low.endswith(OUTPUT_FILE_EXTS) and not low.endswith(".part"):
                fp = os.path.join(root_dir, fn)
                if os.path.isfile(fp) and os.path.getsize(fp) > 0:
                    cands.append(fp)
    if not cands:
        return None
    cands.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    return cands[0]


def _label_num(label):
    m = re.match(r"(\d+)", str(label or ""))
    return int(m.group(1)) if m else 0


def _pick_better(a, b):
    """两条通道都有结果时，选最高画质更高的那个。"""
    if not a:
        return b
    if not b:
        return a
    ha = max([_label_num(v.get("label")) for v in (a.get("videos") or [])] or [0])
    hb = max([_label_num(v.get("label")) for v in (b.get("videos") or [])] or [0])
    return a if ha >= hb else b


def suggest_name(url):
    u = urllib.parse.urlparse(url)
    host = (u.netloc or "").lower().replace("www.", "")
    m = re.search(r"(BV[0-9A-Za-z]{10})", url)
    if m:
        return "bilibili_" + m.group(1)
    seg = [s for s in u.path.split("/") if s]
    tail = re.sub(r"[^\w\-.]", "", seg[-1])[:24] if seg else ""
    site = host.split(".")[0] or "video"
    return f"{site}_{tail}" if tail else site

