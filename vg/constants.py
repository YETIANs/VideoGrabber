#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""静态常量、平台清单与预设表 / Static constants and presets."""
import re

PORT = 8765


UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")


NEED_COOKIE_HOSTS = ("twitter.com", "x.com", "vimeo.com", "instagram.com",
                     "facebook.com", "fb.watch", "twitch.tv",
                     "y.qq.com",        # QQ 音乐未登录取不到播放地址
                     "bilibili.com")   # B 站登录后能拿 1080P


VAULT_MAGIC = b"VG_COOKIES_V1"


VAULT_ITER = 210_000


VAULT_SALT = 16


VAULT_IV = 12


VAULT_KEY_LEN = 32


COOKIE_PLATFORMS = [
    ("bilibili", "B站", ("bilibili.com",), "登录后可下 1080P（未登录只有 480P）"),
    ("x", "X / Twitter", ("x.com", "twitter.com"), "强制登录，否则拿不到视频"),
    ("instagram", "Instagram", ("instagram.com",), "部分内容需要登录"),
    ("douyin", "抖音", ("douyin.com",), "一般不需要，风控时可试"),
    ("youtube", "YouTube", ("youtube.com",), "一般不需要"),
]


PLATFORMS = [
    ("bilibili", "B站", "https://www.bilibili.com", ("bilibili.com", "b23.tv")),
    ("youtube", "YouTube", "https://www.youtube.com", ("youtube.com", "youtu.be")),
    ("douyin", "抖音", "https://www.douyin.com", ("douyin.com",)),
    ("weibo", "微博", "https://weibo.com", ("weibo.com", "weibo.cn")),
    ("kuaishou", "快手", "https://www.kuaishou.com", ("kuaishou.com",)),
    ("x", "X", "https://x.com", ("x.com", "twitter.com")),
    ("instagram", "Instagram", "https://www.instagram.com", ("instagram.com",)),
]


EXT_STORE_CHROME = ("https://chromewebstore.google.com/detail/"
                    "get-cookiestxt-locally/cclelndahbckbenkjhflpdbgdldlbecc")


EXT_STORE_EDGE = "https://microsoftedge.microsoft.com/addons/search/cookies.txt"


EXT_STORE_SEARCH = "https://chromewebstore.google.com/search/cookies.txt"


CDP_PORT = 9333


LOGIN_COOKIE = {
    "bilibili": "SESSDATA",
    "youtube": "SAPISID",
    "x": "auth_token",
    "douyin": "sessionid",
    "weibo": "SUB",
    "netease": "MUSIC_U",
    "qqmusic": "qm_keyst",
    "instagram": "sessionid",
    "vimeo": "vimeo",
    "kuaishou": "kuaishou.server.web_st",
}


BROWSER_EXES = {
    "Chrome": [r"C:\Program Files\Google\Chrome\Application\chrome.exe",
               r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"],
    "Edge": [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
             r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"],
}


OUTPUT_FILE_EXTS = (
    ".mp4", ".m4s", ".mkv", ".webm", ".mov", ".flv",
    ".mp3", ".m4a", ".wav",
    ".gif", ".jpg", ".jpeg", ".png", ".webp", ".avif", ".bmp", ".tiff",
)


DOMESTIC_HOSTS = ("163.com", "bilibili", "douyin", "kuaishou",
                  "kuwo", "qq.com", "kugou", "iqiyi", "youku", "weibo",
                  "zhihu", "acgvideo", "hdslb", "b23.tv")


_TITLE_CACHE_MAX = 256


_HTTP_TEXT_MAX_BYTES = 2 * 1024 * 1024


API_BASE = "https://www.xtdowner.com"


SALT_INNER = "XAZDZD"


SALT_OUTER = "XTv2"


QN_LABEL = {30011: "360P", 30032: "480P", 30064: "720P", 30080: "1080P",
            30112: "1080P+", 30116: "1080P60", 30120: "4K", 30121: "8K",
            30216: "64K", 30232: "132K", 30280: "192K", 30300: "杜比"}


_URL_RE = re.compile(r'https?://[^\s<>"\'，。；、！？）】》」』]+', re.I)


_BARE_RE = re.compile(
    r'(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,}(?::\d+)?'
    r'(?:/[^\s<>"\'，。；、！？）】》」』]*)?', re.I)


SHORT_HOSTS = ("b23.tv", "v.douyin.com", "t.cn", "dwz.cn",
               "v.kuaishou.com", "url.cn", "suo.im")


IMG_LINK_EXTS = (".jpg", ".jpeg", ".png", ".webp", ".gif", ".avif", ".bmp", ".heic")


VIDEO_EXTS = {".mp4", ".mov", ".mkv", ".webm", ".avi", ".flv", ".m4v", ".ts", ".wmv"}


AUDIO_EXTS = {".mp3", ".m4a", ".wav", ".aac", ".flac", ".ogg", ".opus", ".wma"}


ALL_UPLOAD_EXTS = VIDEO_EXTS | AUDIO_EXTS


MIN_KBPS_BY_HEIGHT = {360: 400, 480: 700, 720: 1200, 1080: 2000,
                      1440: 3500, 2160: 6000}


AUDIO_CODEC = {
    "mp3": (["-c:a", "libmp3lame", "-q:a", "2"], ".mp3"),
    "m4a": (["-c:a", "aac", "-b:a", "192k"], ".m4a"),
    "wav": (["-c:a", "pcm_s16le"], ".wav"),
}


CONVERT_PRESET = {
    "mp4": (["-c:v", "libx264", "-preset", "medium", "-pix_fmt", "yuv420p",
             "-c:a", "aac", "-b:a", "128k", "-movflags", "+faststart"], ".mp4"),
    "webm": (["-c:v", "libvpx-vp9", "-crf", "32", "-b:v", "0",
              "-c:a", "libopus", "-b:a", "96k"], ".webm"),
    "mov": (["-c:v", "libx264", "-preset", "medium", "-pix_fmt", "yuv420p",
             "-c:a", "aac", "-b:a", "128k"], ".mov"),
    "mkv": (["-c:v", "libx264", "-preset", "medium", "-pix_fmt", "yuv420p",
             "-c:a", "aac", "-b:a", "128k"], ".mkv"),
}


IMG_TARGETS = {
    "jpg":  ("JPEG", ".jpg"),
    "jpeg": ("JPEG", ".jpg"),
    "png":  ("PNG", ".png"),
    "webp": ("WEBP", ".webp"),
    "avif": ("AVIF", ".avif"),
    "bmp":  ("BMP", ".bmp"),
    "tiff": ("TIFF", ".tiff"),
}


IMG_EXTS = {".jpg", ".jpeg", ".png", ".webp", ".avif", ".bmp", ".tiff", ".tif",
            ".gif", ".heic", ".heif", ".ico", ".jfif"}


IMG_ALIAS = (".jpg", ".jpeg", ".png", ".webp", ".gif", ".avif", ".bmp", ".heic")


SITE_FIRST = ("bilibili", "b23.tv", "douyin", "iesdouyin",
              "weibo", "kuaishou", "ixigua", "iqiyi", "youku",
              "v.qq.com", "douban", "zhihu", "toutiao")

