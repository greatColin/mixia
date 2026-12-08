<template>
  <view class="page">
    <view class="card">
      <text class="title">密匣 · 登录</text>
      <text class="hint">网页开库只要选库 + 输口令，App 多填一个服务器地址，其他和网页一样。</text>

      <text class="label">服务器地址</text>
      <input class="input" v-model="server" placeholder="例如 http://192.168.1.2:8090" placeholder-class="ph" />

      <text class="label">用户名（库名）</text>
      <input class="input" v-model="name" placeholder="和网页开库页选的库名一样" placeholder-class="ph" />

      <text class="label">密码（开库口令）</text>
      <input class="input" v-model="pass" password placeholder="开库口令" placeholder-class="ph" />

      <text class="err" v-if="err">{{ err }}</text>

      <!-- 就两个按钮：登录 / 清除登录信息 -->
      <button class="btn primary" :disabled="busy" @click="onLogin">{{ busy ? "登录中…" : "登录" }}</button>
      <button class="btn ghost" @click="onClear">清除登录信息</button>

      <text class="note">登录信息只存在本机。清除后，服务器地址、用户名、密码都会删掉，下次重新填。</text>
    </view>
  </view>
</template>

<script setup>
import { ref, onMounted } from "vue";
import { loadLogin, saveLogin, clearLogin, tryLogin, normServer } from "../../utils/api.js";

const server = ref("");
const name = ref("");
const pass = ref("");
const err = ref("");
const busy = ref(false);

onMounted(() => {
  const saved = loadLogin();
  server.value = saved.server || "";
  name.value = saved.name || "";
  pass.value = saved.pass || "";
  // 已经登过：直接进首页，不用再点一次登录。
  // 电视上用遥控器选“电视版”进电视页，手机直接进首页；这里先按手机走，电视页在首页里切换。
  if (saved.server && saved.name && saved.pass) {
    uni.reLaunch({ url: "/pages/home/home" });
  }
});

async function onLogin() {
  err.value = "";
  const s = normServer(server.value);
  if (!s || !name.value.trim() || !pass.value) {
    err.value = "服务器地址、用户名、密码都要填";
    return;
  }
  busy.value = true;
  try {
    await tryLogin({ server: s, name: name.value.trim(), pass: pass.value });
    saveLogin({ server: s, name: name.value.trim(), pass: pass.value });
    uni.reLaunch({ url: "/pages/home/home" });
  } catch (e) {
    err.value = e.message || "登录失败";
  } finally {
    busy.value = false;
  }
}

function onClear() {
  clearLogin();
  server.value = "";
  name.value = "";
  pass.value = "";
  err.value = "";
  uni.showToast({ title: "登录信息已清除", icon: "none" });
}
</script>

<style>
.page { min-height: 100vh; display: flex; align-items: center; justify-content: center; background: #07090f; padding: 24px; box-sizing: border-box; }
.card { width: 100%; max-width: 420px; background: #10151f; border: 1px solid rgba(255,255,255,.08); border-radius: 14px; padding: 28px; box-sizing: border-box; }
.title { font-size: 19px; letter-spacing: .14em; display: block; margin-bottom: 8px; }
.hint { font-size: 12px; color: #8b93a3; line-height: 1.8; display: block; margin-bottom: 16px; }
.label { font-size: 13px; color: #c6cddb; display: block; margin: 12px 0 6px; }
.input { width: 100%; padding: 12px; border-radius: 9px; border: 1px solid rgba(255,255,255,.14); background: #0b0f18; color: #e9edf4; font-size: 14px; box-sizing: border-box; }
.ph { color: #5b6474; }
.err { color: #ff8a8a; font-size: 13px; display: block; margin-top: 12px; }
.btn { width: 100%; margin-top: 12px; border-radius: 9px; font-size: 15px; }
.primary { background: #f0b35c; color: #221503; font-weight: 700; }
.ghost { background: transparent; color: #e9edf4; border: 1px solid rgba(255,255,255,.25); }
.note { font-size: 12px; color: #5b6474; line-height: 1.8; display: block; margin-top: 14px; }
</style>
