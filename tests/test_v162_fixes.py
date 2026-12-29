#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Regression tests for VideoGrabber v1.6.2 fixes."""
import http.client
import io
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import server  # noqa: E402


def _fake_addrinfo(ips):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in ips]


class SecurityTests(unittest.TestCase):
    def test_internal_literals_blocked(self):
        blocked = [
            "", "localhost", "foo.localhost", "printer.local",
            "127.0.0.1", "0.0.0.0", "::1", "::ffff:127.0.0.1",
            "10.0.0.1", "172.16.0.5", "192.168.1.10", "169.254.169.254",
            "metadata.google.internal",
        ]
        for h in blocked:
            with self.subTest(host=h):
                self.assertTrue(server._is_internal_host(h, resolve_dns=False))

    def test_dns_rebinding_blocked(self):
        with mock.patch.object(server.socket, "getaddrinfo",
                               return_value=_fake_addrinfo(["127.0.0.1"])):
            self.assertTrue(server._is_internal_host("evil.example"))

        with mock.patch.object(server.socket, "getaddrinfo",
                               return_value=_fake_addrinfo(["93.184.216.34", "10.0.0.2"])):
            self.assertTrue(server._is_internal_host("dual.example"))

        with mock.patch.object(server.socket, "getaddrinfo",
                               side_effect=socket.gaierror("fail")):
            self.assertTrue(server._is_internal_host("nx.example"))

        with mock.patch.object(server.socket, "getaddrinfo",
                               return_value=_fake_addrinfo(["93.184.216.34"])):
            self.assertFalse(server._is_internal_host("public.example"))
            self.assertTrue(server._url_allowed("https://public.example/video"))

    def test_non_http_schemes_blocked(self):
        for url in ("file:///etc/passwd", "ftp://93.184.216.34/a", "javascript:alert(1)"):
            with self.subTest(url=url):
                self.assertFalse(server._url_allowed(url, resolve_dns=False))

    def test_redirect_to_internal_blocked(self):
        handler = server._SafeRedirectHandler()
        req = urllib.request.Request("https://public.example/start")
        for target in ("http://127.0.0.1:8765/api/env",
                       "http://169.254.169.254/latest/meta-data"):
            with self.subTest(target=target):
                with self.assertRaises(urllib.error.URLError):
                    handler.redirect_request(req, None, 302, "Found", {}, target)

    def test_same_origin_rejects_rebinding_and_foreign_origin(self):
        h = object.__new__(server.Handler)
        h.command = "GET"
        h.path = "/api/env"
        h.headers = {"Host": "evil.com:8765"}
        self.assertFalse(h._same_origin())
        h.headers = {"Host": "0.0.0.0:8765"}
        self.assertFalse(h._same_origin())
        h.headers = {"Host": "[::1]:8765"}
        self.assertTrue(h._same_origin())
        h.headers = {"Host": "127.0.0.1:8765", "Origin": "https://evil.com"}
        self.assertFalse(h._same_origin())
        h.headers = {"Host": "127.0.0.1:8765", "Origin": "http://127.0.0.1:8765"}
        self.assertTrue(h._same_origin())
        # 扩展只放行 POST /api/cookies/raw / Extensions restricted to cookie sync
        h.command = "GET"
        h.path = "/api/cookies"
        h.headers = {"Host": "127.0.0.1:8765", "Origin": "chrome-extension://abc"}
        self.assertFalse(h._same_origin())
        h.command = "POST"
        h.path = "/api/cookies/raw"
        h.headers = {"Host": "127.0.0.1:8765", "Origin": "chrome-extension://abc"}
        self.assertTrue(h._same_origin())

    def test_http_text_blocks_internal_and_caps_bytes(self):
        with self.assertRaises(ValueError):
            server._http_text("http://127.0.0.1:8765/api/env")

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, n=-1):
                return b"a" * (n if n >= 0 else 100)

        class FakeOpener:
            def open(self, req, timeout=8):
                return FakeResp()

        with mock.patch.object(server, "_url_allowed", return_value=True):
            out = server._http_text("https://public.example/", opener=FakeOpener(), max_bytes=32)
        self.assertEqual(len(out), 32)

    def test_title_cache_bounded(self):
        orig = dict(server._TITLE_CACHE)
        try:
            server._TITLE_CACHE.clear()
            with mock.patch.object(server, "page_title", side_effect=lambda u: "title-" + u):
                for i in range(server._TITLE_CACHE_MAX + 20):
                    server.fetch_title(f"https://example.com/{i}")
            self.assertLessEqual(len(server._TITLE_CACHE), server._TITLE_CACHE_MAX)
        finally:
            server._TITLE_CACHE.clear()
            server._TITLE_CACHE.update(orig)

    def test_img_download_job_handles_early_error(self):
        tid = "test_img_early_err"
        try:
            with mock.patch.object(server.os, "makedirs", side_effect=OSError("boom")):
                server.img_download_job(tid, "https://public.example/a.jpg", "X:/nope", "a")
            with server.LOCK:
                self.assertEqual(server.TASKS[tid]["state"], "error")
        finally:
            with server.LOCK:
                server.TASKS.pop(tid, None)


class FileAndConcurrencyTests(unittest.TestCase):
    def test_unique_base_covers_new_output_exts(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("clip.gif", "photo.webp", "photo (2).png", "track.wav"):
                with open(os.path.join(tmp, name), "wb") as f:
                    f.write(b"x")
            self.assertEqual(server.unique_base(tmp, "clip", ".gif"), "clip (2)")
            self.assertEqual(server.unique_base(tmp, "photo", ".jpg"), "photo (3)")
            self.assertEqual(server.unique_base(tmp, "track", ".wav"), "track (2)")

    def test_extract_url_normalizes_twitter_to_x(self):
        u1, _ = server.extract_url("https://twitter.com/starwars/status/665052190608723968")
        self.assertEqual(u1, "https://x.com/starwars/status/665052190608723968")
        u2, _ = server.extract_url("https://mobile.twitter.com/a/status/1?s=20")
        self.assertEqual(u2, "https://x.com/a/status/1?s=20")

    def test_concurrent_cookie_updates_atomic_no_loss(self):
        with tempfile.TemporaryDirectory() as tmp:
            cookie_path = os.path.join(tmp, "cookies.txt")
            with mock.patch.object(server, "COOKIE_FILE", cookie_path):
                def worker(i):
                    line = (f".site{i}.example\tTRUE\t/\tTRUE\t2000000000\t"
                            f"tok\tval{i}\n")
                    server._update_cookies("# Netscape HTTP Cookie File\n" + line)

                threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()

                with open(cookie_path, encoding="utf-8") as f:
                    data = f.read()
                for i in range(12):
                    self.assertIn(f".site{i}.example", data)
                leftovers = [n for n in os.listdir(tmp) if n.startswith(".cookies_")]
                self.assertEqual(leftovers, [])

    def test_cancel_ytdlp_style_task_without_popen(self):
        tid = "test_cancel_ytdlp"
        server.set_task(tid, state="downloading", stage="下载中", progress=10)
        try:
            self.assertTrue(server._kill_task(tid))
            self.assertTrue(server._consume_cancelled(tid))
            self.assertFalse(server._consume_cancelled(tid))
            server.set_task(tid, state="done", stage="完成", progress=100)
            self.assertFalse(server._kill_task(tid))
        finally:
            with server.LOCK:
                server.TASKS.pop(tid, None)
            with server.PROC_LOCK:
                server.CANCELLED.discard(tid)

    def test_vault_roundtrip(self):
        try:
            import cryptography  # noqa: F401
        except ImportError:
            self.skipTest("cryptography not installed")
        sample = "# Netscape HTTP Cookie File\n.example.com\tTRUE\t/\tTRUE\t0\ta\tb\n"
        blob = server.vault_encrypt(sample, "StrongPass!1")
        self.assertEqual(server.vault_decrypt(blob, "StrongPass!1"), sample)
        with self.assertRaises(ValueError):
            server.vault_decrypt(blob, "WrongPass!1")
        with self.assertRaises(ValueError):
            server.vault_encrypt(sample, "short")


class HttpEndpointTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.httpd = server.Server(("127.0.0.1", 0), server.Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp.cleanup()

    def _raw_post(self, path, body_bytes, headers):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.putrequest("POST", path)
        for k, v in headers.items():
            conn.putheader(k, v)
        conn.endheaders()
        if body_bytes:
            conn.send(body_bytes)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, data

    def test_grab_ytdlp_blocks_internal_url(self):
        payload = json.dumps({"via": "ytdlp", "url": "http://127.0.0.1:8765/api/env"}).encode()
        status, data = self._raw_post(
            "/api/grab", payload,
            {"Content-Type": "application/json", "Content-Length": str(len(payload))})
        self.assertEqual(status, 400)
        self.assertIn("内网", data.decode("utf-8"))

    def test_post_rejects_bad_and_huge_content_length(self):
        status, _ = self._raw_post(
            "/api/parse", b"",
            {"Content-Type": "application/json", "Content-Length": "abc"})
        self.assertEqual(status, 400)

        status, _ = self._raw_post(
            "/api/parse", b"",
            {"Content-Type": "application/json", "Content-Length": str(20 * 1024 * 1024)})
        self.assertEqual(status, 413)

        for raw in (b"[]", b'"hello"', b"123"):
            with self.subTest(raw=raw):
                status, _ = self._raw_post(
                    "/api/parse", raw,
                    {"Content-Type": "application/json", "Content-Length": str(len(raw))})
                self.assertEqual(status, 400)

    def test_api_files_lists_new_extensions(self):
        out = self.tmp.name
        for name in ("a.gif", "b.webp", "c.wav", "d.mkv", ".hidden.mp4", "notes.txt"):
            with open(os.path.join(out, name), "wb") as f:
                f.write(b"ok")
        with mock.patch.object(server, "load_out", return_value=out):
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            conn.request("GET", "/api/files")
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
            conn.close()
        names = {item["name"] for item in body["files"]}
        self.assertEqual(names, {"a.gif", "b.webp", "c.wav", "d.mkv"})

    def test_extension_token_auth_and_rotation(self):
        tok_path = os.path.join(self.tmp.name, "ext_token.txt")
        with mock.patch.object(server, "EXT_TOKEN_FILE", tok_path):
            # 假扩展不能读 /api/extension 拿口令 / Extensions cannot fetch token
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            conn.request("GET", "/api/extension",
                         headers={"Origin": "chrome-extension://evil"})
            self.assertEqual(conn.getresponse().status, 403)
            conn.close()

            # 没带口令 / 错口令都必须 403 / Missing or wrong token returns 403
            payload = json.dumps({"cookies": []}).encode("utf-8")
            ext_hdr = {
                "Content-Type": "application/json",
                "Content-Length": str(len(payload)),
                "Origin": "chrome-extension://evil",
            }
            st, _ = self._raw_post("/api/cookies/raw", payload, ext_hdr)
            self.assertEqual(st, 403)

            st, _ = self._raw_post("/api/cookies/raw", payload,
                                   dict(ext_hdr, **{"X-VG-Token": "wrong"}))
            self.assertEqual(st, 403)

            # 正确口令能通过鉴权，落到参数校验 400 / Valid token passes auth
            tok1 = server._load_or_create_ext_token()
            st, _ = self._raw_post("/api/cookies/raw", payload,
                                   dict(ext_hdr, **{"X-VG-Token": tok1}))
            self.assertEqual(st, 400)

            # 轮换口令后旧口令立刻失效 / Rotate invalidates old token
            st, data = self._raw_post(
                "/api/extension/token/rotate", b"{}",
                {"Content-Type": "application/json", "Content-Length": "2"})
            self.assertEqual(st, 200)
            tok2 = json.loads(data.decode("utf-8"))["token"]
            self.assertNotEqual(tok1, tok2)

            st, _ = self._raw_post("/api/cookies/raw", payload,
                                   dict(ext_hdr, **{"X-VG-Token": tok1}))
            self.assertEqual(st, 403)
            st, _ = self._raw_post("/api/cookies/raw", payload,
                                   dict(ext_hdr, **{"X-VG-Token": tok2}))
            self.assertEqual(st, 400)

    def test_config_merge_and_cobalt_channel(self):
        cfg_path = os.path.join(self.tmp.name, "config.json")
        with mock.patch.object(server, "CONFIG_PATH", cfg_path):
            server.save_out(self.tmp.name)
            st, _ = self._raw_post(
                "/api/channels/cobalt",
                json.dumps({"url": "file:///etc/passwd"}).encode("utf-8"),
                {"Content-Type": "application/json",
                 "Content-Length": str(len(json.dumps({"url": "file:///etc/passwd"})))})
            self.assertEqual(st, 400)

            body = json.dumps({"url": "http://127.0.0.1:9000", "api_key": "secret123"}).encode()
            st, _ = self._raw_post(
                "/api/channels/cobalt", body,
                {"Content-Type": "application/json", "Content-Length": str(len(body))})
            self.assertEqual(st, 200)
            # 保存目录不得被覆盖，密钥不得明文回传 / Preserve out & hide api_key
            self.assertEqual(server.load_out(), self.tmp.name)
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            conn.request("GET", "/api/env")
            env_d = json.loads(conn.getresponse().read().decode("utf-8"))
            conn.close()
            self.assertTrue(env_d["channels"]["cobalt"])
            self.assertTrue(env_d["channels"]["cobalt_has_key"])
            self.assertNotIn("secret123", json.dumps(env_d))

            # 恶意 cobalt 返回内网地址时必须拦截 / Reject SSRF media URL from cobalt
            class FakeResp:
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

                def read(self, n=-1):
                    return json.dumps({
                        "status": "tunnel",
                        "url": "http://127.0.0.1:8765/api/env"
                    }).encode("utf-8")

            with mock.patch.object(server.urllib.request, "urlopen",
                                   return_value=FakeResp()):
                self.assertIsNone(server.parse_via_cobalt("https://example.com/v", False))

    def test_optional_cli_channels_and_grab_ssrf(self):
        with mock.patch.object(server, "find_bbdown", return_value=None):
            self.assertIsNone(server.parse_via_bbdown("https://www.bilibili.com/video/BV1", False))

        with mock.patch.object(server, "find_bbdown", return_value="BBDown.exe"), \
             mock.patch.object(server, "fetch_title", return_value="B站测试"):
            r = server.parse_via_bbdown("https://www.bilibili.com/video/BV1", False)
            self.assertEqual(r["via"], "bbdown")

        payload = json.dumps({"via": "bbdown", "url": "http://127.0.0.1:8765/api/env"}).encode()
        st, _ = self._raw_post(
            "/api/grab", payload,
            {"Content-Type": "application/json", "Content-Length": str(len(payload))})
        self.assertEqual(st, 400)

    def test_audio_job_accepts_audio_file_and_cleans_partial(self):
        out = self.tmp.name
        src = os.path.join(out, "voice.wav")
        with open(src, "wb") as f:
            f.write(b"RIFF" + b"\x00" * 64)

        class FakeProc:
            returncode = 1

        tid = "test_audio_only"
        try:
            with mock.patch.object(server, "find_ffmpeg", return_value="ffmpeg"), \
                 mock.patch.object(server, "_video_duration", return_value=5.0), \
                 mock.patch.object(server, "_probe_video", return_value=(0, 0, 0, 5.0)), \
                 mock.patch.object(server, "_run_ffmpeg_with_progress", return_value=FakeProc()):
                server._audio_job(tid, src, out, "voice_out", "mp3")
            with server.LOCK:
                stage = server.TASKS[tid]["stage"]
            # 不能再报错「没有视频画面」/ Must not reject pure audio input
            self.assertNotIn("没有视频画面", stage)
        finally:
            with server.LOCK:
                server.TASKS.pop(tid, None)

        # 负时间/0 时长必须直接拦下 / Reject invalid start/duration
        tid2 = "test_trim_bad_dur"
        try:
            with mock.patch.object(server, "find_ffmpeg", return_value="ffmpeg"), \
                 mock.patch.object(server, "_probe_video", return_value=(1280, 720, 30, 10.0)):
                server._trim_job(tid2, src, out, "clip", 0, -2)
            with server.LOCK:
                self.assertIn("大于 0", server.TASKS[tid2]["stage"])
        finally:
            with server.LOCK:
                server.TASKS.pop(tid2, None)

    def test_gif_target_kb_does_not_swallow_cancel(self):
        out = self.tmp.name
        src = os.path.join(out, "v.mp4")
        with open(src, "wb") as f:
            f.write(b"0" * 64)
        tid = "test_gif_cancel"
        try:
            with mock.patch.object(server, "find_ffmpeg", return_value="ffmpeg"), \
                 mock.patch.object(server, "_video_duration", return_value=5.0), \
                 mock.patch.object(server, "upload_dir", return_value=out), \
                 mock.patch.object(server, "_render_gif", side_effect=RuntimeError("已取消")):
                server._to_gif_job(tid, src, out, "g", 12, 480, None, None, target_kb=200)
            with server.LOCK:
                self.assertEqual(server.TASKS[tid]["state"], "error")
                self.assertIn("已取消", server.TASKS[tid]["stage"])
        finally:
            with server.LOCK:
                server.TASKS.pop(tid, None)

    def test_ensure_extension_dir_upgrades_older_version(self):
        with tempfile.TemporaryDirectory() as src_root, tempfile.TemporaryDirectory() as data_root:
            src_ext = os.path.join(src_root, "extension")
            dst_ext = os.path.join(data_root, "extension")
            os.makedirs(src_ext)
            os.makedirs(dst_ext)
            with open(os.path.join(src_ext, "manifest.json"), "w", encoding="utf-8") as f:
                json.dump({"version": "1.1.0"}, f)
            with open(os.path.join(src_ext, "popup.js"), "w", encoding="utf-8") as f:
                f.write("// v1.1.0")
            with open(os.path.join(dst_ext, "manifest.json"), "w", encoding="utf-8") as f:
                json.dump({"version": "1.0.0"}, f)
            with open(os.path.join(dst_ext, "popup.js"), "w", encoding="utf-8") as f:
                f.write("// v1.0.0")
            with mock.patch.object(server, "RES_DIR", src_root), \
                 mock.patch.object(server, "DATA_DIR", data_root):
                out = server.ensure_extension_dir()
                self.assertEqual(out, dst_ext)
                with open(os.path.join(dst_ext, "popup.js"), encoding="utf-8") as f:
                    self.assertEqual(f.read(), "// v1.1.0")

    def test_run_job_cleans_partial_on_error(self):
        out = self.tmp.name
        tid = "test_run_job_clean"
        try:
            def fake_save(url, dest, on_progress=None):
                with open(dest, "wb") as f:
                    f.write(b"partial")

            class FailRun:
                returncode = 1
                stderr = "ffmpeg boom"

            with mock.patch.object(server, "load_out", return_value=out), \
                 mock.patch.object(server, "find_ffmpeg", return_value="ffmpeg"), \
                 mock.patch.object(server, "save_stream", side_effect=fake_save), \
                 mock.patch.object(server.subprocess, "run", return_value=FailRun()):
                server._run_job(tid, None, "https://public.example/a.m4a", None, "bad_audio", "mp3")
            self.assertFalse(os.path.exists(os.path.join(out, "bad_audio.mp3")))
            self.assertFalse(os.path.exists(os.path.join(out, ".parts", f"{tid}.src")))
        finally:
            with server.LOCK:
                server.TASKS.pop(tid, None)


if __name__ == "__main__":
    unittest.main(verbosity=2)
