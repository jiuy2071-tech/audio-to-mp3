# 🎵 Audio to MP3 — 网页版音频批量转 MP3 工具

零依赖 Node.js 网页工具：**拖拽上传 → 自动排队 → 批量转成本地可播放的 MP3（192kbps）**。

专门针对两类痛点场景设计：
1. **复杂文件名**（中文 / 空格 / 括号）：调用 ffmpeg 一律使用参数数组，不经过 shell，杜绝路径被截断
2. **平台加密格式**：自动识别并解密 QQ音乐（mgg/mflac/qmc 全系）、酷狗 KGM、网易 NCM 等，再转 MP3

## ✨ 功能特性

- 🖱️ **网页拖拽批量上传**，自动排队串行转换，实时显示状态（排队中 / 转换中 / 已完成 / 失败原因）
- 🎧 **输出 192kbps MP3**，自动保留 标题 / 歌手 / 专辑 ID3 标签
- 🔓 **QQ音乐全系加密解密**：
  | 加密版本 | 识别方式 | 处理 |
  |---|---|---|
  | 老版静态密钥 | 尾部无密钥标记 | 离线自动解密 |
  | v1 内嵌密钥（含 EncV2） | 尾部 4 字节 keyLen | 离线自动解密 |
  | QTag | 尾部 `QTag` 标记 | 离线自动解密 |
  | **musicex（新版）** | 尾部 `musicex\0` 标记 | 调官方 GetEVkey 接口换密钥（需 QQ音乐登录 cookie） |
- 🛡️ **文件名安全**：输出保留中文/空格/括号（Windows 与播放器均支持），仅去除非法字符 `<>:"/\|?*`，重名自动追加 `(1)(2)`
- 🔧 端口占用自动顺延、ffmpeg 路径 / 工作目录 / 码率 / 并发数均可配置

## 🚀 快速开始（Windows）

**前置条件**：安装 [Node.js](https://nodejs.org/)（≥18）与 [ffmpeg](https://www.gyan.dev/ffmpeg/builds/)（需在 PATH 中或设置 `FFMPEG_PATH`）。

```bash
git clone https://github.com/<你的用户名>/<仓库名>.git
cd <仓库名>
npm start          # 或 node server.js
```

然后双击项目里的 **`启动转换工具.bat`**（Windows）——会自动启动服务并**自动打开浏览器**，无需手动复制网址。

浏览器打开 **http://127.0.0.1:8085**，拖拽文件即可批量转换。成品输出到 `output/` 目录。

## ⚙️ 配置（环境变量）

| 变量 | 默认值 | 说明 |
|---|---|---|
| `PORT` | `8085` | 监听端口（占用自动 +1） |
| `WORK_DIR` | 项目所在目录 | 工作目录（含 uploads/output/failed），可改到任意位置 |
| `FFMPEG_PATH` | 内置路径 | ffmpeg.exe 完整路径 |
| `MAX_PARALLEL` | `1` | 同时转换任务数 |
| `MP3_BITRATE` | `192k` | 输出码率 |
| `QQ_COOKIE_PATH` | `工作目录/QQ音乐_登录cookie.txt` | QQ音乐登录 cookie 文件路径 |

> 工作目录默认就是**项目克隆所在目录**（server.js 所在处），数据写入其下的 `uploads/`、`output/`、`failed/`。
> 想换位置就设 `WORK_DIR`，例如 Windows：`set WORK_DIR=E:\audio`，Linux/macOS：`export WORK_DIR=/home/me/audio`。

## 🔑 QQ音乐新版加密（musicex）需要登录凭据

QQ音乐 2023 年后会员下载为「专属格式」（musicex），密钥不写入文件，必须调用官方
`GetEVkey` 接口、用**下载时那个 QQ音乐账号**的登录凭据换取：

1. 浏览器登录 https://y.qq.com → F12 → Application → Cookies → `https://y.qq.com`
2. 复制 `uin` 与 `psrf_qqmusic_key`（或 `qm_keyst` / `qqmusic_key`）的值
3. 保存为**工作目录**下的 `QQ音乐_登录cookie.txt`（默认即项目目录，页面顶部会提示实际路径）：
   ```
   uin=1234567890; psrf_qqmusic_key=xxxxx;
   ```
4. 重新上传即可（仅上传歌曲 ID 与文件名，不上传音频内容）

>

## 📁 项目结构

```
├── server.js            # 服务端（HTTP + 上传 + 队列 + ffmpeg 转码）
├── decrypt-qmc.js       # QMC/MGG 解密（unlock-music 算法移植）
├── decrypt-qq.js        # QQ音乐全系解密（含 musicex 联网换密钥）
├── public/index.html    # 网页界面
├── launcher.ps1         # Windows 启动器（自动打开浏览器）
├── 启动转换工具.bat     # 双击启动
├── uploads/             # 原始上传（gitignored）
├── output/              # MP3 成品（gitignored）
└── failed/              # 失败日志（gitignored）
```

## 🛠️ 技术说明

- **零第三方依赖**：仅用 Node.js 内置模块（http / fs / child_process / crypto），Node ≥18 自带 fetch
- **转换引擎**：ffmpeg（libmp3lame）
- **解密算法**：QMC2（ekeyDecrypt + QMC2MAP/QMC2RC4），移植自 unlock-music 与 FlyingMouse（均 MIT，见 LICENSE）
- **并发模型**：单进程队列，可调 `MAX_PARALLEL`

## ⚖️ 免责声明

本工具仅用于技术学习与**转换你自己合法拥有的音频文件**。请尊重各平台的版权与用户协议，
不要用于传播未经授权的音乐内容。因使用本工具产生的任何版权问题，由使用者自行承担。

## 📄 License

[MIT](LICENSE)
