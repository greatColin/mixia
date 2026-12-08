<script setup>
import { onLaunch } from "@dcloudio/uni-app";

// 启动时：如果本地存过登录信息，直接进首页/电视页；没有就停在登录页。
// 判断逻辑在登录页和首页里，不在这里跳转，避免电视遥控器下首屏闪。
onLaunch(() => {});
</script>

<style>
page { background: #07090f; color: #e9edf4; }
</style>
