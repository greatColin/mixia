<template>
  <web-view :src="url" v-if="url"></web-view>
  <view class="empty" v-else>
    <text>没有可打开的详情地址。</text>
  </view>
</template>

<script setup>
import { ref } from "vue";
import { onLoad } from "@dcloudio/uni-app";

const url = ref("");

onLoad((options) => {
  url.value = options.url ? decodeURIComponent(options.url) : "";
});
</script>

<style>
.empty { padding: 24px; color: #8b93a3; }
</style>
