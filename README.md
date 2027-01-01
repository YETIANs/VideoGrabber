# 视频提取器 · VideoGrabber

一个完全跑在本地的视频/音频下载工具。双击启动一个小服务，浏览器里贴链接即可把视频存到本机。

> 只用来自行备份和学习，下载内容的版权归原平台与作者所有。

## 特性

- **纯本地运行**：服务只监听 `127.0.0.1`，解析、下载、合并全部在本机完成，不上传任何数据
- **多通道解析**：国内平台走解析站（B站内置 BBDown 兜底），海外平台走 yt-dlp（可配自建 cobalt 兜底）
- **画质可选**：多档画质列表，自动挑 H.264 + AAC 保证播放器兼容
- **音视频合并**：内置 ffmpeg，分离的 DASH 流自动合成 mp4
- **MP3 导出**：单独提取音轨转码为 mp3
- **视频转 GIF**：本地上传视频，调帧率/宽度/起止时间，两级调色板出高清 GIF
- **平台快捷入口**：点平台按钮直接跳转，复制链接后自动识别
- **登录状态同步**：配套浏览器扩展，一键把登录态同步给本地服务
- **零第三方 Web 依赖**：后端用 Python 标准库 `http.server`，无需 Flask/FastAPI

## 运作原理 / How It Works

> 全部解析、下载、合并、转码都在你本机完成，不上传任何文件。
> Everything runs locally on your machine with zero cloud uploads.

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

完整图文说明（含下载时序图、安全边界与常见问题）：[docs/how-it-works.md](docs/how-it-works.md)

## 支持的平台

| 类别 | 平台 |
|---|---|
| 内置快捷入口 | B站、YouTube、抖音、微博、快手、X、Instagram |
| 其他海外站点 | 由 yt-dlp 覆盖（Facebook、Reddit、Twitch、Vimeo、SoundCloud、Bandcamp 等） |
| 需登录 | X、部分 Instagram / 抖音内容、B站高清 |

## 提取通道

- **解析站通道**：国内平台默认主力
- **yt-dlp 通道**：海外平台主力（自动归一化 `twitter.com` → `x.com`）
- **BBDown 通道**：B站高画质兜底（已放在 `bin\BBDown.exe`，安装包自动带上）
- **cobalt 通道**：可选自建实例兜底（可在页面「提取通道 → cobalt」配置地址与 Api-Key）

## 本地处理工具

- 转 GIF（支持手动宽高或按目标体积迭代压缩）
- 视频压缩（按 CRF 或目标体积反算码率）
- 裁剪、抽音频（支持纯音频转码）、转格式（MP4/WebM/MOV/MKV）
- 图片转格式（Pillow：JPG/PNG/WebP/AVIF/BMP/TIFF）
- Cookie 加密备份 / 恢复（PBKDF2-HMAC-SHA256 + AES-256-GCM）

## 快速开始

```bash
# 依赖：Python 3.9+、ffmpeg、yt-dlp
pip install -U yt-dlp

python server.py
# 浏览器打开 http://127.0.0.1:8765
```

Windows 上直接双击 `启动.bat`。

## 目录结构

```
server.py          入口、HTTP 路由、Cookie/CDP、通道调度与本地任务
vg/
  constants.py     平台清单、预设表与静态常量
  security.py      加密备份、SSRF/DNS/重定向防护与安全文件名
  helpers.py       URL 归一化、Cookie 合并、分类与错误说明
  tasks.py         任务状态、并发锁、取消标志与 ffmpeg 进度运行器
index.html         前端单页界面（含暗色模式）
extension/         浏览器扩展 v1.1.0（需在本地页面复制扩展口令配对）
bin/BBDown.exe     B站 BBDown 命令行工具
docs/
  how-it-works.md  中英对照运作原理与流程图 / How It Works page
tests/             回归测试（python tests/test_v162_fixes.py）
release.py         一键打包与发版脚本
installer.iss      Inno Setup 打包脚本
启动.bat           Windows 启动脚本
```

运行时会在 `%LOCALAPPDATA%\VideoGrabber`（或自订数据目录）生成：

```
config.json    保存目录与 cobalt 通道配置
cookies.txt    登录凭证（敏感，已在 .gitignore 中排除）
ext_token.txt  浏览器扩展配对口令（敏感，已在 .gitignore 中排除）
downloads/     默认下载目录
```

## 安全设计

- 只绑 `127.0.0.1`，局域网访问不到
- 校验 `Host` / `Origin` / `Referer` 防 CSRF 与 DNS Rebinding；扩展来源仅放行 `POST /api/cookies/raw` 且必须带匹配的 `X-VG-Token` 配对口令
- 只接受公开 `http/https` 链接，校验全部 DNS `A`/`AAAA` 解析结果与每一跳重定向，挡内网与 SSRF
- 文件读取和删除使用 `basename` 白名单防路径穿越，预览接口附带 `X-Content-Type-Options: nosniff`
- Cookie 写入与配对口令更新全部加锁并采用临时文件 + `os.replace` 原子替换
- 临时文件放 `.parts/` 子目录，失败或取消自动清理半成品

## 打包

```bash
# 单文件 exe（内含 Python、yt-dlp、ffmpeg）
pyinstaller --onefile --name VideoGrabber ^
  --add-data "index.html;." --add-data "extension;extension" ^
  --add-binary "ffmpeg.exe;." --collect-all yt_dlp --collect-submodules vg server.py

# 安装程序
ISCC installer.iss
```

## 说明

- 解析第三方站点靠的是它们的公开接口，站点改版可能失效
- Chrome 137 起禁止程序自动安装扩展，扩展需要手动加载一次
- 请控制请求频率，不要给别人的服务器造成压力
