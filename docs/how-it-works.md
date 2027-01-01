# 运作原理 / How It Works

> 这页用最简单的方式讲清楚 VideoGrabber 在你电脑上是怎么工作的。
> A plain-language walkthrough of how VideoGrabber runs locally on your machine.

[← 返回首页 / Back to README](../README.md)

---

## 1. 总览 / Big Picture

所有解析、下载、合并、转码都在你自己的电脑上完成，不会把你的文件或登录状态上传到任何第三方服务器。

Everything runs locally on your computer. Your files and cookies are never uploaded to any third-party cloud.

```mermaid
flowchart TD
    A["粘贴链接或上传文件 / Paste URL or upload file"] --> B["本地网页界面 / Local web UI (127.0.0.1:8765)"]
    C["浏览器扩展 / Browser extension"] -->|"配对口令同步 / Sync with token"| D["登录状态 / Saved cookies"]

    B --> E{"选择操作 / Action"}
    E -->|"下载视频 / Download video"| F["安全检查 / Safety check"]
    F --> G{"国内平台 / CN site"}
    G -->|"是 / Yes"| H["解析站 / Online parser"]
    H -->|"B站或无结果时 / Fallback or HD"| I["BBDown 或 yt-dlp / BBDown or yt-dlp"]
    G -->|"否 / No"| J["海外主通道 / Global yt-dlp"]
    J -->|"失败 / Fallback"| K["自建备用 / Self-hosted cobalt"]
    K -->|"失败 / Fallback"| H

    D -.->|"需要登录时使用 / If login required"| I
    D -.->|"需要登录时使用 / If login required"| J

    H --> L["下载并合并 / Download and merge (ffmpeg)"]
    I --> L
    J --> L
    K --> L

    E -->|"处理本地文件 / Local tools"| M["GIF、压缩、裁剪、音频、转格式、图片 / Local media tools"]

    L --> N["防重名保存到本地 / Save without overwriting"]
    M --> N
    N --> O["网页列表查看与另存为 / View and save in UI"]
```

---

## 2. 下载一条视频时发生了什么 / What Happens When You Download

```mermaid
sequenceDiagram
    actor U as 你 / You
    participant UI as 本地网页 / Local UI
    participant S as 本地服务 / Local server
    participant P as 解析通道 / Parser
    participant F as ffmpeg

    U->>UI: 粘贴链接并点提取 / Paste URL and click Parse
    UI->>S: POST /api/parse
    S->>S: 检查是否公开网址 / Block internal URLs
    S->>P: 按平台选通道取画质 / Pick channel and get qualities
    P-->>S: 返回画质列表 / Return available streams
    S-->>UI: 显示可选画质与音频 / Show options

    U->>UI: 选择画质点下载 / Pick quality and download
    UI->>S: POST /api/grab
    S->>F: 音视频分开时自动合并 / Merge video and audio
    F-->>S: 生成完整 mp4 或 mp3 / Output final file
    S-->>UI: 进度 100% 并更新列表 / Done and refresh file list
```

---

## 3. 通道怎么选 / How Channels Are Chosen

| 场景 / Scenario | 优先级 / Priority | 说明 / Notes |
|---|---|---|
| 国内平台 / CN sites (B站、抖音、微博、快手) | 解析站 → BBDown (B站) → yt-dlp | 平时走解析站更快；B站有登录态时会再比一次高画质 / Parser first; Bilibili tries BBDown or higher-quality yt-dlp |
| 海外平台 / Global sites (YouTube、X、Instagram) | yt-dlp → 自建 cobalt → 解析站 | `twitter.com` 会自动转成 `x.com` 以匹配登录态 / Normalizes `twitter.com` to `x.com` for cookie matching |
| 并发限制 / Concurrency | 下载最多 3 个，本地处理最多 2 个 | 避免打满 CPU 或卡死网络 / Keeps CPU and network responsive |

---

## 4. 登录状态与安全边界 / Cookies and Safety

```mermaid
flowchart LR
    EXT["浏览器扩展 v1.1.0 / Extension"] -->|"必须带配对口令 / Must send pairing token"| API["POST /api/cookies/raw"]
    OTHER["其他恶意网页或扩展 / Other sites or extensions"] -->|"被拦截 / Blocked (403)"| API
    API --> CK["cookies.txt (本机原子写入 / Atomic local write)"]
    CK <-->|"口令加密备份 / Password encrypted"| VAULT[".vgc.txt 备份文件 / Backup file"]
    CK -.->|"仅发给对应站点 / Only for matching site"| DL["下载器 / Downloader"]
```

- **只监听本机 / Localhost only**：服务只绑 `127.0.0.1`，同一 Wi-Fi 下的其他设备访问不到。
- **扩展配对口令 / Pairing token**：除了你本机网页，扩展只能调用同步 Cookie 这一个接口，且必须带对 `X-VG-Token`。
- **防止乱访问内网 / SSRF guard**：每次解析和跳转都会检查域名解析出的 IP，回环和内网地址一律拒绝。
- **不吞不毁 / Safe writes**：Cookie 和口令用临时文件写完再替换；失败或取消时自动删掉下载到一半的残片。

---

## 5. 本地处理工具怎么跑 / How Local Tools Work

- **不上传原片 / No cloud upload**：你选的文件只复制到下载目录同盘的隐藏 `.uploads/` 目录，不占系统盘空间，也不会被程序自动删除。
- **调用本机引擎 / Local engines**：视频/GIF/音频交给内置 `ffmpeg`；图片转格式交给 `Pillow`。
- **独立进度与超时 / Isolated progress and timeout**：6 个工具各有各的进度轮询，互不覆盖；卡住的任务到点自动中止，防止占死队列。
- **防重名覆盖 / No silent overwrite**：所有输出（`.mp4`、`.mkv`、`.webm`、`.mov`、`.mp3`、`.m4a`、`.wav`、`.gif`、`.jpg`、`.png`、`.webp`、`.avif` 等）遇到同名会自动加 `(2)`、`(3)`。

---

## 6. 常见问题 / FAQ

**为什么删掉了 TikTok 和小红书？ / Why were TikTok and Xiaohongshu removed?**
这两个平台目前反爬和时效参数限制很重，测试中经常解析不到内容。精简掉不可靠入口，只保留更稳的平台。

**为什么有些链接提示要登录？ / Why do some links ask for login?**
X、部分抖音和 Instagram 内容，以及 B站 1080P 以上画质，平台本身只对登录用户开放。用配套扩展同步一次就行。

**为什么要配一次扩展口令？ / Why paste a pairing token once?**
防止浏览器里装的其他扩展偷偷连上你本机的 VideoGrabber 读取数据或乱写 Cookie。只要粘一次，扩展会自动记住。

**`cobalt` 通道为什么没内置？ / Why is cobalt not bundled?**
`cobalt` 是基于 Node.js 的服务端项目，官方公共接口有验证限制，塞进 Windows 安装包不划算。如果你自己搭了实例，直接在页面填地址和可选 Api-Key 就能接上。
