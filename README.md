# 密匣 mixia

真正的项目代码在这里。演示空间（密匣演示）只是用来看效果的静态演示页，不是真实可用的项目。

## 目录分开

- `web/` —— 网页端：服务器、片库、加密 vault、上传、播放、详情页。手机也是走这里，是全屏 WebApp（PWA），没有单独的原生手机代码。
  - 入口：`web/mixia.py`、`web/media_srv.py`、`web/ui_yingku.html`
  - 手机全屏：`web/pwa/`（清单、图标）、`/manifest.webmanifest`、`/tv` 电视版网页
  - 详情组件：`web/components/`
  - 海报等展示图：`web/artwork.py`
  - AI 用法：`web/skills/`
- `app/` —— 客户端壳子，和网页端分开。
  - `app/tv/` —— 电视端 Android TV 壳子（全屏 WebView，打开 `web/` 的 `/tv`）
  - `app/uniapp/` —— 手机 + 电视的 uni-app 前端，登录页在 `app/uniapp/pages/login/login.vue`
  - `app/phone/` —— 手机端说明，代码在 `app/uniapp/` 里

## 怎么跑网页端

```bash
cd web
python3 mixia.py init <库目录> --pass <口令>
python3 mixia.py web --name <库名> --pass <口令>
```

电视在 `app/tv/README.md` 里有安装和打包说明。
