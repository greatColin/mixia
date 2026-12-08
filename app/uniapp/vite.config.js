import { defineConfig } from "vite";
import uni from "@dcloudio/vite-plugin-uni";

// uni-app vite 工程：pnpm install 后用 pnpm dev:app-android 调试，
// pnpm build:app-android 编前端资源，再走 HBuilderX 云打包 / Android Studio 出 APK。
export default defineConfig({
  plugins: [uni()],
});
