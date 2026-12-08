<template>
  <view class="page">
    <text class="title">密匣 · 电视</text>
    <text class="hint">遥控器方向键移动焦点，确定键进详情，返回键回列表。卡片要大、字要大，和 web/ 的 /tv 一样。</text>

    <!-- 电视搜索框：能聚焦、能输入。限制：电视没有虚拟键盘，输入靠遥控器自带输入法
         或手机遥控 App 打字；这里不做电视虚拟键盘，先保证能搜。 -->
    <view class="search">
      <input class="search-input" ref="searchInput" v-model="q" type="text" placeholder="搜标题、剧集、演员、简介、标签…" confirm-type="search" @confirm="doSearch" />
      <button class="search-btn" @click="focusSearch">搜索</button>
      <button class="search-btn ghost" v-if="q" @click="clearSearch">清除</button>
    </view>
    <text class="search-note">输入靠电视自带输入法或手机遥控 App 打字。</text>

    <text class="err" v-if="err">{{ err }}</text>
    <view class="grid">
      <view class="card" v-for="(v, i) in items" :key="v.id || i" :class="{ focus: i === focus }" @click="openDetail(v)">
        <text class="name"><text v-for="(part, j) in hiParts(v.t || v.title || v.name)" :key="j" :class="{ hit: part.hit }">{{ part.t }}</text></text>
      </view>
    </view>
    <text class="empty" v-if="!items.length && !err && searched">没找到「{{ q }}」，换个词试试。</text>
    <text class="empty" v-if="!items.length && !err && !searched">片库是空的，或还没拉到数据。</text>
  </view>
</template>

<script setup>
import { ref, onMounted, onUnmounted } from "vue";
import { loadLogin, fetchData, detailUrl, splitHighlight, saveRecent } from "../../utils/api.js";

const items = ref([]);
const focus = ref(0);
const err = ref("");
const q = ref("");
const searched = ref(false);
const searchInput = ref(null);
let timer = null;

async function loadList() {
  const saved = loadLogin();
  err.value = "";
  try {
    const extra = q.value.trim()
      ? "?sq=" + encodeURIComponent(q.value.trim()) + "&limit=48"
      : "?limit=48";
    const data = await fetchData(saved.server, extra);
    items.value = data.items || data.list || data.rows || (Array.isArray(data) ? data : []);
    focus.value = 0;
  } catch (e) {
    err.value = e.message || "拉片库失败";
  }
}

onMounted(async () => {
  const saved = loadLogin();
  if (!saved.server) return uni.reLaunch({ url: "/pages/login/login" });
  await loadList();
});

function doSearch() {
  clearTimeout(timer);
  searched.value = !!q.value.trim();
  if (q.value.trim()) saveRecent(q.value.trim());
  loadList();
}

function clearSearch() {
  q.value = "";
  searched.value = false;
  loadList();
}

function focusSearch() {
  // 遥控器按“搜索”按钮时，把焦点给输入框，电视自带输入法弹出来。
  if (searchInput.value && searchInput.value.focus) searchInput.value.focus();
  else doSearch();
}

function hiParts(title) {
  return splitHighlight(title || "", q.value);
}

// 电视遥控器：方向键移焦点（网格 3 列，上下跳一行），确定键进详情。
// 真机上如果 HBuilderX 的 TV 焦点组件更好用，换 uniapp-tv / uniapp-x 的 TV 组件也行，
// 这里先用最简单的焦点下标，逻辑和 web/ 的 /tv 保持一致。未在真机验过。
const COLS = 3;

function move(d) {
  const n = items.value.length;
  if (!n) return;
  focus.value = Math.min(n - 1, Math.max(0, focus.value + d));
}

function openDetail(v) {
  const saved = loadLogin();
  const url = detailUrl(saved.server, v);
  if (!url) return;
  uni.navigateTo({ url: "/pages/detail/detail?url=" + encodeURIComponent(url) });
}

function onKey(e) {
  const k = e.key || "";
  if (k === "ArrowRight") move(1);
  else if (k === "ArrowLeft") move(-1);
  else if (k === "ArrowDown") move(COLS);
  else if (k === "ArrowUp") move(-COLS);
  else if (k === "Enter") openDetail(items.value[focus.value]);
}

onMounted(() => {
  // App 的 webview 里遥控器按键以 keydown 形式进来；页面销毁时摘掉监听。
  if (typeof document !== "undefined") document.addEventListener("keydown", onKey);
});

onUnmounted(() => {
  if (typeof document !== "undefined") document.removeEventListener("keydown", onKey);
});
</script>

<style>
.page { min-height: 100vh; background: #07090f; padding: 32px; box-sizing: border-box; }
.title { font-size: 40px; font-weight: 700; display: block; }
.hint { font-size: 16px; color: #8b93a3; display: block; margin: 12px 0 24px; }
.search { display: flex; gap: 12px; align-items: center; }
.search-input { flex: 1; height: 56px; padding: 0 18px; background: #10151f; border: 2px solid rgba(255,255,255,.2); border-radius: 12px; color: #e9edf4; font-size: 20px; }
.search-input:focus { border-color: #f0b35c; }
.search-btn { height: 56px; padding: 0 24px; background: #f0b35c; color: #221503; font-size: 20px; font-weight: 700; border-radius: 12px; border: 0; }
.search-btn.ghost { background: transparent; color: #e9edf4; border: 2px solid rgba(255,255,255,.25); }
.search-note { font-size: 14px; color: #5b6474; display: block; margin: 10px 0 20px; }
.grid { display: flex; flex-wrap: wrap; gap: 20px; }
.card { width: 30%; min-width: 360px; background: #10151f; border-radius: 12px; padding: 26px; box-sizing: border-box; border: 4px solid transparent; }
.card.focus { border-color: #f0b35c; }
.name { font-size: 22px; display: block; }
.hit { background: rgba(240,179,92,.45); border-radius: 3px; }
.err { color: #ff8a8a; font-size: 16px; display: block; margin-top: 12px; }
.empty { color: #5b6474; font-size: 18px; display: block; margin-top: 20px; }
</style>
