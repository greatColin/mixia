# 密匣 · 电视端（Android TV 壳子）

电视装不了浏览器，所以给电视单独做了一个最小的壳子：全屏 WebView，
打开就是电视版网页（`/tv`，大卡片、大字、遥控器方向键导航），没有浏览器上下边框。
片库、解密、转码都在服务器那头，电视只负责显示和播放，不另外存片。

## 适用

- 雷鸟鹤 6 26 款（MT9653，四核 A73）：64 位硬件，装 `arm64-v8a` 那个包。
- 更老的 32 位电视：装 `armeabi-v7a` 那个包。
- 系统：灵控系统 3.0（Android TV），有 WebView 就行。

## 先装到电视上

1. 在这台电脑上编出 APK（见下面“打包”）。
2. 电视开 ADB 调试（设置 → 关于 → 连点版本号开开发者选项 → 开 USB 调试），
   电脑和电视连同一个 Wi-Fi，跑：
   ```
   adb connect <电视IP>:5555
   adb install app/build/outputs/apk/release/app-arm64-v8a-release.apk
   ```
   不想用 adb 也可以把 APK 拷到 U 盘，插电视上装。
3. 第一次打开会弹框让填服务器地址，填家里的地址，例如：
   ```
   http://192.168.1.2:8090
   ```
   填完就打开电视版片库。以后想改地址，按遥控器菜单键（MENU）再填。

## 打包（需要 Android Studio / SDK，本机没有编过）

前提：JDK 17、Android SDK（API 34）、Android Studio（自带 SDK 也行）。

```bash
cd app/tv
./gradlew assembleRelease
```

编完在 `app/build/outputs/apk/release/` 里，一共两个包：

- `app-armeabi-v7a-release.apk`（32 位）
- `app-arm64-v8a-release.apk`（64 位，鹤 6 26 款用这个）

注意：

- 这份代码在本机（没有 Android SDK 的机器）上没有编出过 APK，
  第一次编请在装了 Android Studio 的电脑上编，缺什么它会自己提示下载。
- release 包现在用 debug 签名占位，只能自己家装着玩；
  要正式分发再配自己的 keystore。
- 最低支持 Android 5.0（API 21），目标 API 34。

## 遥控器

- 方向键：移动焦点，焦点到哪张卡，哪张卡就换成 4 帧拼图预览。
- 确定（OK）：进详情 / 播放。
- 返回：详情页回列表，列表页再按一次退出。
- 菜单键（MENU）：改服务器地址。

## 自签 HTTPS 怎么处理

服务器用 `web/mixia.py web --https` 时是自签证书，电视第一次打开会弹提示：

> 证书是自签的，只认这台局域网服务器，继续吗？

点“继续”后，这台电视只信任这一个地址的自签证书；公网地址一律不放行。
不想弹这个提示，就用 `http://`（只在自家局域网内用），或者给服务器配一个
受信任的证书。

## 里面的文件

- `app/src/main/java/com/mixia/tv/MainActivity.kt`：全部逻辑，一个 Activity + 一个 WebView。
- `app/src/main/AndroidManifest.xml`：Leanback 启动、横屏、全屏、允许局域网明文 http。
- `app/src/main/res/xml/network_security_config.xml`：只允许局域网地址走明文 http。
- `app/build.gradle.kts`：两个 ABI 分包（armeabi-v7a / arm64-v8a）。
