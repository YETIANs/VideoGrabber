#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""加密备份、SSRF 防护与安全文件名 / Crypto, SSRF guard, safe names."""
import base64
import hashlib
import ipaddress
import os
import re
import socket
import urllib.error
import urllib.parse
import urllib.request

from .constants import (
    ALL_UPLOAD_EXTS, IMG_EXTS, OUTPUT_FILE_EXTS,
    VAULT_ITER, VAULT_IV, VAULT_KEY_LEN, VAULT_MAGIC, VAULT_SALT,
)

def vault_key(password, salt):
    """口令 → 密钥。PBKDF2-HMAC-SHA256，和云析一样的 210000 轮。"""
    if not password:
        raise ValueError("要设一个口令")
    if len(password) < 8:
        raise ValueError("口令至少 8 位，短了容易被猜")
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, VAULT_ITER, VAULT_KEY_LEN)


def vault_encrypt(plain, password):
    """把明文加密成一段 base64：魔数|盐|IV|密文。"""
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        raise RuntimeError("缺少 cryptography，没法加密，重装一下程序")

    salt = os.urandom(VAULT_SALT)
    iv = os.urandom(VAULT_IV)
    key = vault_key(password, salt)
    ct = AESGCM(key).encrypt(iv, plain.encode("utf-8"), VAULT_MAGIC)
    return base64.b64encode(VAULT_MAGIC + salt + iv + ct).decode("ascii")


def vault_decrypt(data, password):
    """解密；口令错或文件被改都会在这里被 GCM 的 tag 挡下来。"""
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        raise RuntimeError("缺少 cryptography，没法解密，重装一下程序")

    blob = data.strip()
    try:
        raw = base64.b64decode(blob, validate=True)
    except Exception:
        raise ValueError("这不是有效的备份内容（不是 base64）")

    if not raw.startswith(VAULT_MAGIC):
        raise ValueError("这不是本程序导出的加密备份")

    off = len(VAULT_MAGIC)
    if len(raw) < off + VAULT_SALT + VAULT_IV + 16:
        raise ValueError("备份文件不完整")
    salt = raw[off:off + VAULT_SALT]
    iv = raw[off + VAULT_SALT:off + VAULT_SALT + VAULT_IV]
    ct = raw[off + VAULT_SALT + VAULT_IV:]

    if not password:
        raise ValueError("要输入导出口令")
    key = vault_key(password, salt)
    try:
        plain = AESGCM(key).decrypt(iv, ct, VAULT_MAGIC)
    except Exception:
        raise ValueError("口令不对，或者备份文件被改过")
    return plain.decode("utf-8")


def _ip_is_internal(ip):
    """判断 IP 是否内网或保留地址 / Check if IP is private or reserved."""
    # 兼容 ::ffff:127.0.0.1 这类映射地址 / Unwrap IPv4-mapped IPv6
    if getattr(ip, "ipv4_mapped", None) is not None:
        ip = ip.ipv4_mapped
    return (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_reserved or ip.is_multicast or ip.is_unspecified)


def _is_internal_host(host, resolve_dns=True):
    """内网 / 回环 / 保留地址：不让服务去请求它们（防 SSRF）。"""
    h = (host or "").lower().strip("[]").rstrip(".")
    if not h:
        return True
    if h in ("localhost", "127.0.0.1", "0.0.0.0", "::1", "metadata.google.internal"):
        return True
    if h.endswith(".localhost") or h.endswith(".local"):
        return True
    try:
        return _ip_is_internal(ipaddress.ip_address(h))
    except ValueError:
        pass
    if not resolve_dns:
        return False
    # 校验全部 DNS 解析结果，挡住 DNS Rebinding / Validate all A/AAAA records
    try:
        infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return True
    if not infos:
        return True
    for info in infos:
        raw_ip = info[4][0].split("%", 1)[0]
        try:
            if _ip_is_internal(ipaddress.ip_address(raw_ip)):
                return True
        except ValueError:
            return True
    return False


def _url_allowed(url, resolve_dns=True):
    try:
        p = urllib.parse.urlparse(url)
    except Exception:
        return False
    if p.scheme not in ("http", "https"):
        return False
    return not _is_internal_host(p.hostname, resolve_dns=resolve_dns)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """重定向每一跳都复检目标地址 / Re-check SSRF on every redirect hop."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urljoin(req.full_url, newurl)
        if not _url_allowed(target):
            raise urllib.error.URLError("重定向目标属于内网或非法地址")
        return super().redirect_request(req, fp, code, msg, headers, target)


_SAFE_OPENER = urllib.request.build_opener(_SafeRedirectHandler())


def unique_base(out, name, ext=None):
    """同名文件不覆盖，自动加 (2)(3)。"""
    exts = {e.lstrip(".").lower() for e in OUTPUT_FILE_EXTS if e != ".m4s"}
    if ext:
        exts.add(ext.lstrip(".").lower())

    def taken(n):
        return any(os.path.exists(os.path.join(out, f"{n}.{e}")) for e in exts)

    if not taken(name):
        return name
    i = 2
    while taken(f"{name} ({i})"):
        i += 1
    return f"{name} ({i})"


def safe_name(s, maxlen=90):
    s = re.sub(r'[\\/:*?"<>|\r\n\t]', "_", s).strip(" .")
    return s[:maxlen] or "video"


def safe_upload_name(fn):
    base = os.path.basename(fn or "video")
    stem, ext = os.path.splitext(base)
    ext = ext.lower()
    # 认识的扩展名原样保留；不认识的只要格式正常也保留，别偷偷改成 .mp4
    allowed = ALL_UPLOAD_EXTS | globals().get("IMG_EXTS", set())
    if ext not in allowed:
        if not re.fullmatch(r"\.[a-z0-9]{1,5}", ext):
            ext = ".mp4"
    stem = re.sub(r'[\\/:*?"<>|\r\n\t]', "_", stem).strip(" .") or "video"
    return stem[:60] + ext


def _is_image_bytes(head):
    """看文件头判断是不是真图片，防着服务器返回一坨 HTML 错误页。"""
    if not head or len(head) < 12:
        return False
    return (head[:3] == b"\xff\xd8\xff"                       # jpeg
            or head[:8] == b"\x89PNG\r\n\x1a\n"               # png
            or head[:4] == b"RIFF"                            # webp
            or head[:6] in (b"GIF87a", b"GIF89a")             # gif
            or head[4:8] == b"ftyp")                          # avif/heic

