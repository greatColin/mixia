# 密匣 · 手机和电视（去掉浏览器边框）

电视装不了浏览器，手机浏览器上下两条栏占地方，所以手机和电视都走全屏，
不用原生浏览器那套框。

## 手机：WebApp（PWA，不用另外装 App）

服务器已经会发这些东西（都在 `web/media_srv.py` 里，不用另配）：

- `/manifest.webmanifest`：名字“密匣”、全屏打开（standalone）、深色主题。
- `/icon-192.png`、`/icon-512.png`、`/apple-touch-icon.png`、`/icon.svg`：图标。
- `/sw.js`：只缓存清单和图标，页面、接口、视频一律走网络（视频是每请求解密的，绝不能进缓存）。

装到主屏幕：

- 安卓 Chrome：打开片库 → 菜单 →“添加到主屏幕”（或“安装应用”）。
- iPhone Safari：打开片库 → 分享 →“添加到主屏幕”。

装好后点桌面的“密匣”图标打开，就是全屏的，没有地址栏和底部栏。
页面用 `100dvh` + `viewport-fit=cover`，刘海和圆角处用安全区内边距避开。

注意：

- 局域网 `http://` 下，Chrome 可能不弹“安装应用”，但“添加到主屏幕”仍能建一个无地址栏的快捷方式。
- 要完整安装提示，用 `web/mixia.py web --https`（自签证书，手机上信任一次），
  或在 localhost 上打开。
- Service Worker 只在 localhost / https 下能注册成功，http 局域网下会静默失败，
  不影响正常看片。

## 电视：Android TV 壳子

见 `tv/README.md`。一个 Activity + 一个全屏 WebView，打开就是电视版网页：

- 入口：`/tv`（等价于 `/?tv=1`），大卡片、大字、焦点框加粗。
- 遥控器：方向键移动焦点，焦点到哪张卡就预览哪张（4 帧拼图），确定进详情/播放，返回回列表，菜单键改服务器地址。
- 两个 ABI 分包：鹤 6 26 款（MT9653，64 位）装 `arm64-v8a`，老的 32 位电视装 `armeabi-v7a`。
- 自签证书：只认局域网地址，且要用户当面点“继续”才信任，公网地址一律拦截。

打包需要 Android Studio / SDK，本机没有编出过 APK，第一次编请在装了 Android Studio
的电脑上编（`cd app/tv && ./gradlew assembleRelease`）。
