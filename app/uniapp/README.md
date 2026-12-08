# 密匣 App（uni-app）

手机和电视共用这一套前端代码，后端就是 `web/` 的片库服务。

- 手机：触屏版，`src/pages/home/home.vue`
- 电视：遥控器版，`src/pages/tv/tv.vue`，大卡片、大字、金色焦点框
- 登录：`src/pages/login/login.vue`，先填服务器地址，再填用户名、密码

## 登录和网页有什么不一样

网页开库只要两样：选库 + 输口令。App 多一样：

|  | 网页 | App |
| --- | --- | --- |
| 服务器地址 | 不用填（就在服务器本机上打开） | 要填，例如 `http://192.168.1.2:8090` |
| 用户名 | 选库名 | 填库名，和网页选的一样 |
| 密码 | 开库口令 | 开库口令，和网页一样 |

登录页就两个按钮：**登录** 和 **清除登录信息**。登录成功后，服务器地址、用户名、密码存在本机；点清除就全删掉，下次重新填。

登录流程：先问服务器 `/api/data`，通了说明服务已经开着；不通就按网页的办法 POST `/_open`（库名 + 口令）开库，等 2.5 秒再问一次。

## 在你电脑上跑 / 打包

这台机器上没有 HBuilderX，也编不出 APK，打包那一步要在你电脑上做：

```bash
cd app/uniapp
npm install          # 或 pnpm install
npm run dev:app-android   # 调试
npm run build:app-android # 编前端资源，还不是 APK
```

出 APK 二选一：

1. HBuilderX：打开项目 → 发行 → 原生 App-云打包 → 安卓，勾上 `arm64-v8a`（鹤 6 26 款用这个）。
2. 本地：`npm run build:app-plus` 后，用 Android Studio 打开生成的安卓工程打 APK。

`src/manifest.json` 里 `appid` 现在是 `__UNI__XXXXXXX` 占位，打包前在 HBuilderX 里填你自己的 DCloud 应用 ID。

## 目录

- `src/pages/login/` 登录页
- `src/pages/home/` 手机首页
- `src/pages/tv/` 电视页
- `src/pages/detail/` 详情页（web-view 打开服务器的 `/r/<id>`，合集是 `/s/<sid>`）
- `src/utils/api.js` 登录、存取、拉片库的共用代码
- `src/manifest.json` / `src/pages.json` / `package.json` uni-app 工程配置

## 本次已跑过

- npm 有，Node v24，npm 10.9.4。
- 一开始 package.json 里 @dcloudio 的版本号写错了，npm 找不到，已改成 vue3 线的 3.0.0-5030920261208002 / 5030920261208001，`npm install` 通过。
- uni-app vite 工程要求文件在 `src/` 下，已把 manifest/pages/main/App/pages/utils 移进 `src/`。
- `npm run build:app-android` 已跑通，产物在 `dist/build/app/`，`target/mixia-app-cloud.zip` 就是源码 + 这份 dist，不含 node_modules。

## 搜索（2026-12-08 刚加）

- 手机首页、电视页都有搜索框，调服务端 `/api/data?sq=关键词`（sq 是标题搜索参数，q 是标签面板那边搜标签名的，别混了）。
- 多个词按空格分开，都要对上；搜标题、剧集名、简介/演员、标签；搜到的词在标题里高亮；最近搜过的词存在本机，最多 6 个。
- 电视页的搜索框能聚焦、能输入，但电视没有虚拟键盘，输入靠遥控器自带输入法或手机遥控 App 打字；先不做电视虚拟键盘。
