# VideoGrabber

[简体中文](README.md) | **[English](README.en.md)**

A local-first video and audio downloader. Start the small local server, paste a link in your browser, and save media directly to your computer.

> For personal backup and learning only. All copyrights belong to the original platforms and creators.

## Features

- **100% local**: Listens only on `127.0.0.1`. Parsing, downloading, merging, and conversion all happen on your machine.
- **Multi-channel extraction**: Online parser for Chinese sites (with bundled BBDown fallback for Bilibili), `yt-dlp` for global sites (plus optional self-hosted `cobalt` fallback).
- **Quality picker**: Choose resolution and prefer H.264 + AAC for broad player compatibility.
- **Auto merge**: Built-in `ffmpeg` merges separate DASH video and audio tracks into MP4.
- **MP3 export**: Extract and convert audio tracks to MP3.
- **Local media tools**: GIF conversion, compression, trimming, audio extraction, container conversion, and image conversion.
- **Quick platform shortcuts**: Jump to supported sites and auto-detect pasted share links.
- **Browser extension sync**: One-click cookie sync protected by a local pairing token.
- **Zero third-party web framework**: Built with Python's standard library `http.server`.

## How It Works

> Everything runs on your computer. No user files or cookies are uploaded to third-party servers.

```mermaid
flowchart TD
    A["Paste URL or upload file"] --> B["Local web UI (127.0.0.1:8765)"]
    C["Browser extension"] -->|"Sync with pairing token"| D["Saved cookies (cookies.txt)"]

    B --> E{"Action"}
    E -->|"Download video"| F["Safety check"]
    F --> G{"Chinese site?"}
    G -->|"Yes"| H["Online parser"]
    H -->|"Bilibili fallback or HD"| I["BBDown or yt-dlp"]
    G -->|"No"| J["yt-dlp"]
    J -->|"Fallback"| K["Self-hosted cobalt"]
    K -->|"Fallback"| H

    D -.->|"If login required"| I
    D -.->|"If login required"| J

    H --> L["Download and merge (ffmpeg)"]
    I --> L
    J --> L
    K --> L

    E -->|"Local tools"| M["GIF / Compress / Trim / Audio / Convert / Image"]

    L --> N["Save without overwriting"]
    M --> N
    N --> O["Browse and save in UI"]
```

Full walkthrough (download sequence diagram, safety boundaries, and FAQ): [docs/how-it-works.en.md](docs/how-it-works.en.md)

## Supported Platforms

| Category | Platforms |
|---|---|
| Built-in shortcuts | Bilibili, YouTube, Douyin, Weibo, Kuaishou, X, Instagram |
| Other global sites | Covered by `yt-dlp` (Facebook, Reddit, Twitch, Vimeo, SoundCloud, Bandcamp, etc.) |
| Login may be required | X, some Instagram / Douyin posts, Bilibili 1080P+ |

## Extraction Channels

- **Online parser**: Default for mainland Chinese sites.
- **yt-dlp**: Default for global sites (automatically normalizes `twitter.com` to `x.com`).
- **BBDown**: Bilibili HD fallback (bundled at `bin\BBDown.exe` in the Windows installer).
- **cobalt**: Optional self-hosted fallback configurable inside the UI with an optional API key.

## Local Media Tools

- Video to GIF (manual width or target-size iterative compression)
- Video compression (CRF or target file size)
- Video trimming, audio extraction (supports audio-only files), format conversion (MP4/WebM/MOV/MKV)
- Image conversion via Pillow (JPG/PNG/WebP/AVIF/BMP/TIFF)
- Encrypted cookie backup and restore (PBKDF2-HMAC-SHA256 + AES-256-GCM)

## Quick Start

```bash
# Requirements: Python 3.9+, ffmpeg, yt-dlp
pip install -U yt-dlp

python server.py
# Open http://127.0.0.1:8765
```

On Windows, double-click `启动.bat`.

## Project Layout

```
server.py          Entry point, HTTP routes, cookie/CDP handling, channel routing, jobs
vg/
  constants.py     Platform definitions, presets, static constants
  security.py      Vault crypto, SSRF/DNS/redirect guards, safe filenames
  helpers.py       URL normalization, cookie merging, classification, error messages
  tasks.py         Task registry, locks, cancellation flags, ffmpeg progress runner
index.html         Single-page web UI (light and dark themes)
extension/         Browser extension v1.1.0 (paired with local token)
bin/BBDown.exe     BBDown CLI for Bilibili
docs/
  how-it-works.md     Chinese walkthrough
  how-it-works.en.md  English walkthrough
tests/             Regression tests (python tests/test_v162_fixes.py)
release.py         One-command build and release script
installer.iss      Inno Setup installer script
启动.bat           Windows launcher
```

Runtime files stored in `%LOCALAPPDATA%\VideoGrabber` (or your custom data folder):

```
config.json    Download folder and cobalt settings
cookies.txt    Login cookies (sensitive, excluded via .gitignore)
ext_token.txt  Browser extension pairing token (sensitive, excluded via .gitignore)
downloads/     Default output folder
```

## Security

- Binds to `127.0.0.1` only (not reachable from the LAN).
- Validates `Host`, `Origin`, and `Referer` against CSRF and DNS rebinding.
- Browser extension origins are restricted to `POST /api/cookies/raw` and must present a matching `X-VG-Token` pairing token.
- Allows only public `http/https` URLs, checking all DNS `A`/`AAAA` records and every redirect hop against internal/private IP ranges.
- Enforces `basename` allowlists for file downloads/deletes and sends `X-Content-Type-Options: nosniff` on previews.
- Cookie and token writes are locked and replaced atomically via temp file + `os.replace`.
- Temporary files live in `.parts/` and partial outputs are cleaned up on failure or cancellation.

## Packaging

```bash
pyinstaller --onefile --name VideoGrabber ^
  --add-data "index.html;." --add-data "extension;extension" ^
  --add-binary "ffmpeg.exe;." --collect-all yt_dlp --collect-submodules vg server.py

ISCC installer.iss
```

## Notes

- Public third-party parser APIs can break when source platforms change their web pages.
- Chrome 137+ disables automatic extension installation, so load the unpacked extension once manually.
- Please keep request rates reasonable.
