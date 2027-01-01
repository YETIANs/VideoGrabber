# How It Works

[简体中文](how-it-works.md) | **[English](how-it-works.en.md)** | [← Back to README](../README.en.md)

> A plain-language walkthrough of how VideoGrabber runs locally on your computer.

---

## 1. Big Picture

Parsing, downloading, merging, and converting all happen locally on your machine. Your files and cookies are never uploaded to third-party servers.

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

---

## 2. What Happens When You Download

```mermaid
sequenceDiagram
    actor U as You
    participant UI as Local UI
    participant S as Local server
    participant P as Parser channel
    participant F as ffmpeg

    U->>UI: Paste link and click Parse
    UI->>S: POST /api/parse
    S->>S: Block internal/private URLs
    S->>P: Pick channel and fetch qualities
    P-->>S: Return stream list
    S-->>UI: Show video and audio options

    U->>UI: Choose quality and download
    UI->>S: POST /api/grab
    S->>F: Merge split video and audio
    F-->>S: Write final mp4 or mp3
    S-->>UI: Progress 100% and refresh list
```

---

## 3. How Channels Are Chosen

| Scenario | Priority | Notes |
|---|---|---|
| Chinese sites (Bilibili, Douyin, Weibo, Kuaishou) | Online parser → BBDown (Bilibili) → yt-dlp | Online parser is tried first; Bilibili also checks higher quality via `yt-dlp` when logged in |
| Global sites (YouTube, X, Instagram) | yt-dlp → self-hosted cobalt → online parser | Automatically rewrites `twitter.com` to `x.com` so saved cookies match |
| Concurrency | Up to 3 downloads, 2 local jobs | Keeps CPU and bandwidth responsive |

---

## 4. Cookies and Safety

```mermaid
flowchart LR
    EXT["Browser extension v1.1.0"] -->|"Must send pairing token"| API["POST /api/cookies/raw"]
    OTHER["Other websites or extensions"] -->|"Blocked (403)"| API
    API --> CK["cookies.txt (atomic write)"]
    CK <-->|"Password encrypted"| VAULT[".vgc.txt backup file"]
    CK -.->|"Matching sites only"| DL["Downloader"]
```

- **Localhost only**: Listens strictly on `127.0.0.1`, unreachable from other devices on the same network.
- **Extension pairing token**: Outside the local web UI, browser extensions can only hit `POST /api/cookies/raw` and must send a valid `X-VG-Token`.
- **SSRF protection**: Every URL and redirect hop resolves DNS and rejects loopback, link-local, and private IP ranges.
- **Atomic writes and cleanup**: Cookie and token updates write to a temp file and swap via `os.replace`. Partial outputs are deleted on error or cancellation.

---

## 5. How Local Tools Work

- **No cloud uploads**: Selected files are stored in a hidden `.uploads/` directory on the same drive as your download folder and are never automatically deleted.
- **Local engines**: `ffmpeg` powers video, GIF, and audio tasks; `Pillow` handles image conversion.
- **Isolated progress and timeouts**: Each of the 6 tools tracks its own polling timer, and stalled jobs time out automatically so the queue never deadlocks.
- **No silent overwrites**: All outputs (`.mp4`, `.mkv`, `.webm`, `.mov`, `.mp3`, `.m4a`, `.wav`, `.gif`, `.jpg`, `.png`, `.webp`, `.avif`, etc.) automatically append `(2)`, `(3)` when a name already exists.

---

## 6. FAQ

**Why were TikTok and Xiaohongshu removed?**
Heavy anti-bot restrictions and short-lived tokens made them unreliable during testing. Keeping only reliable shortcuts makes the app cleaner.

**Why do some links ask for login?**
X, certain Douyin and Instagram posts, and Bilibili 1080P+ streams require an authenticated session. Sync cookies once with the companion extension.

**Why paste a pairing token once?**
It prevents other extensions installed in your browser from talking to your local VideoGrabber server. You only paste it once and the extension saves it locally.

**Why is `cobalt` not bundled?**
`cobalt` is a Node.js server project and its official public API enforces bot verification, so bundling it into a Windows installer isn't practical. If you self-host an instance, paste its URL (and optional API key) in the UI.
