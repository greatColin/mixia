<template>
  <view class="page">
    <view class="top">
      <text class="title">密匣</text>
      <view class="row">
        <button class="mini" @click="goTv">电视版</button>
        <button class="mini" @click="onLogout">退出登录</button>
      </view>
    </view>

    <!-- 搜索框：手机上就在顶栏下面一眼能看到，不藏在菜单里 -->
    <view class="search">
      <input class="search-input" v-model="q" type="text" placeholder="搜标题、剧集、演员、简介、标签…" confirm-type="search" @confirm="doSearch" />
      <button class="search-clear" v-if="q" @click="clearSearch">×</button>
    </view>
    <view class="recent" v-if="recent.length && !q">
      <text class="recent-label">最近搜过：</text>
      <button class="recent-chip" v-for="r in recent" :key="r" @click="searchWord(r)">{{ r }}</button>
    </view>

    <!-- 标签区默认收起：只看到已选条件（没选就写“全部”）+ 筛选按钮；点开再选，选完点“完成”就收起来 -->
    <view class="filter-bar">
      <text class="fb-label">已选</text>
      <text class="fb-all" v-if="!selTags.length">全部</text>
      <view class="fb-chips">
        <button class="fb-pill" v-for="t in selTags" :key="t" @click="toggleTag(t)">{{ t }} ×</button>
      </view>
      <button class="fb-clear" v-if="selTags.length" @click="clearTags">清空</button>
      <view class="fb-spacer" />
      <button class="fb-toggle" @click="toggleTagPanel">{{ tagOpen ? "收起 ▴" : "筛选 ▾" }}</button>
    </view>
    <view class="tag-panel" v-if="tagOpen">
      <input class="tag-search" v-model="tagKw" placeholder="搜标签…" />
      <view class="tag-group" v-for="g in filteredGroups" :key="g.code">
        <text class="tag-group-name">{{ g.name }} · {{ g.tags.length }} 个</text>
        <view class="tag-chips">
          <button class="tag-chip" :class="{ on: selTags.includes(t[0]) }" v-for="t in shownTags(g)" :key="t[0]" @click="toggleTag(t[0])">{{ t[0] }} ({{ t[1] }})</button>
        </view>
        <button class="tag-more" v-if="g.tags.length > 6 && !tagExpanded[g.code]" @click="tagExpanded[g.code] = true">展开更多 ({{ g.tags.length - 6 }} 个)</button>
      </view>
      <text class="empty" v-if="!filteredGroups.length">没有对得上的标签</text>
      <button class="tag-done" @click="doneTags">完成，收起</button>
      <button class="tag-manage" @click="openTagManage">去网页端管理标签</button>
    </view>

    <text class="err" v-if="err">{{ err }}</text>
    <view class="grid">
      <view class="card" v-for="v in items" :key="v.id || v.t" @click="openDetail(v)">
        <text class="name"><text v-for="(part, i) in hiParts(v.t || v.title || v.name)" :key="i" :class="{ hit: part.hit }">{{ part.t }}</text></text>
        <text class="meta">{{ v.cat || v.kind || "" }}</text>
      </view>
    </view>
    <text class="empty" v-if="!items.length && !err && searched">没找到「{{ q }}」，换个词试试。</text>
    <text class="empty" v-if="!items.length && !err && !searched">片库是空的，或还没拉到数据。</text>
  </view>
</template>

<script setup>
import { ref, onMounted, watch, computed } from "vue";
import { loadLogin, clearLogin, fetchData, fetchTags, detailUrl, splitHighlight, getRecent, saveRecent } from "../../utils/api.js";

const items = ref([]);
const err = ref("");
const q = ref("");
const searched = ref(false);
const recent = ref(getRecent());
// 标签筛选：默认收起，只留已选小药丸；selTags 拼进 /api/data 的 ?tag= 参数（多选=同时满足）。
const selTags = ref([]);
const tagOpen = ref(false);
const tagGroups = ref([]);
const tagKw = ref("");
const tagExpanded = ref({});
const tagLoaded = ref(false);
// 搜标签：只筛名字，命中那组才留；没搜就全留。
const filteredGroups = computed(() => {
  const kw = tagKw.value.trim();
  if (!kw) return tagGroups.value;
  return tagGroups.value
    .map((g) => ({ ...g, tags: g.tags.filter((t) => t[0].includes(kw)) }))
    .filter((g) => g.tags.length);
});
let timer = null;

onMounted(async () => {
  const saved = loadLogin();
  if (!saved.server) return uni.reLaunch({ url: "/pages/login/login" });
  await loadList();
});

async function loadList() {
  const saved = loadLogin();
  err.value = "";
  try {
    let extra = "?limit=48";
    if (q.value.trim()) extra += "&sq=" + encodeURIComponent(q.value.trim());
    selTags.value.forEach((t) => { extra += "&tag=" + encodeURIComponent(t); });
    const data = await fetchData(saved.server, extra);
    items.value = data.items || data.list || data.rows || (Array.isArray(data) ? data : []);
  } catch (e) {
    err.value = e.message || "拉片库失败";
  }
}

// 标签面板：点开才拉一次；每组默认只露前 6 个，点“展开更多”再看全部。
async function toggleTagPanel() {
  tagOpen.value = !tagOpen.value;
  if (tagOpen.value && !tagLoaded.value) {
    const saved = loadLogin();
    try {
      const data = await fetchTags(saved.server, "?size=200");
      tagGroups.value = data.groups || [];
      tagLoaded.value = true;
    } catch (e) {
      err.value = e.message || "拉标签失败";
    }
  }
}

function toggleTag(t) {
  const i = selTags.value.indexOf(t);
  if (i >= 0) selTags.value.splice(i, 1);
  else selTags.value.push(t);
  loadList();
}

function clearTags() {
  selTags.value = [];
  loadList();
}

function doneTags() {
  tagOpen.value = false;
  loadList();
}

function shownTags(g) {
  return tagExpanded.value[g.code] ? g.tags : g.tags.slice(0, 6);
}

function openTagManage() {
  // App 里先不做完整的标签管理页：打开网页端 /tags 管理（改名/换分组/调顺序都在那）。
  const saved = loadLogin();
  if (!saved.server) return;
  uni.navigateTo({ url: "/pages/detail/detail?url=" + encodeURIComponent(saved.server.replace(/\/+$/, "") + "/tags") });
}

// 输入停 350ms 再查，和网页版一样，不用每敲一个字都问一次服务器。
watch(q, () => {
  clearTimeout(timer);
  timer = setTimeout(() => {
    searched.value = !!q.value.trim();
    if (q.value.trim()) saveRecent(q.value.trim());
    recent.value = getRecent();
    loadList();
  }, 350);
});

function doSearch() {
  clearTimeout(timer);
  searched.value = !!q.value.trim();
  if (q.value.trim()) saveRecent(q.value.trim());
  recent.value = getRecent();
  loadList();
}

function searchWord(w) {
  q.value = w;
  doSearch();
}

function clearSearch() {
  q.value = "";
  searched.value = false;
  loadList();
}

function hiParts(title) {
  return splitHighlight(title || "", q.value);
}

function goTv() {
  uni.navigateTo({ url: "/pages/tv/tv" });
}

function onLogout() {
  clearLogin();
  uni.reLaunch({ url: "/pages/login/login" });
}

function openDetail(v) {
  // 进详情页：用 web-view 打开服务器上的详情（普通 /r/<id>，合集 /s/<sid>）。
  const saved = loadLogin();
  const url = detailUrl(saved.server, v);
  if (!url) return uni.showToast({ title: "打不开这个条目", icon: "none" });
  uni.navigateTo({ url: "/pages/detail/detail?url=" + encodeURIComponent(url) });
}
</script>

<style>
.page { min-height: 100vh; background: #07090f; padding: 16px; box-sizing: border-box; }
.top { display: flex; justify-content: space-between; align-items: center; }
.title { font-size: 20px; font-weight: 700; }
.row { display: flex; gap: 8px; }
.mini { font-size: 13px; padding: 6px 10px; background: #10151f; color: #e9edf4; border: 1px solid rgba(255,255,255,.2); border-radius: 8px; }
.search { display: flex; align-items: center; gap: 8px; margin-top: 14px; padding: 0 14px; height: 44px; background: rgba(255,255,255,.055); border: 1px solid rgba(255,255,255,.14); border-radius: 999px; }
.search-input { flex: 1; color: #e9edf4; font-size: 14px; }
.search-clear { width: 22px; height: 22px; border-radius: 50%; background: rgba(255,255,255,.14); color: #e9edf4; font-size: 14px; line-height: 22px; text-align: center; border: 0; padding: 0; }
.recent { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-top: 10px; font-size: 12px; color: #8b93a3; }
.recent-chip { padding: 4px 10px; border-radius: 999px; border: 1px solid rgba(255,255,255,.14); background: rgba(255,255,255,.05); color: #c6cddb; font-size: 12px; }
.filter-bar { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-top: 12px; padding: 10px 12px; background: rgba(22,29,41,.68); border: 1px solid rgba(255,255,255,.08); border-radius: 12px; }
.fb-label { font-size: 12px; color: #8b93a3; }
.fb-all { font-size: 13px; color: #8b93a3; }
.fb-chips { display: flex; flex-wrap: wrap; gap: 6px; }
.fb-pill { padding: 4px 10px; border-radius: 999px; background: rgba(240,179,92,.18); border: 1px solid rgba(240,179,92,.6); color: #f0b35c; font-size: 12px; }
.fb-clear { font-size: 12px; color: #8b93a3; background: transparent; border: 0; padding: 4px; }
.fb-spacer { flex: 1; }
.fb-toggle { padding: 6px 12px; border-radius: 9px; border: 1px solid rgba(240,179,92,.5); background: rgba(240,179,92,.12); color: #f0b35c; font-size: 13px; }
.tag-panel { margin-top: 10px; padding: 12px; background: #10151f; border: 1px solid rgba(255,255,255,.08); border-radius: 12px; }
.tag-search { width: 100%; padding: 10px 12px; border-radius: 9px; border: 1px solid rgba(255,255,255,.14); background: #0b0f18; color: #e9edf4; font-size: 14px; box-sizing: border-box; }
.tag-group { margin-top: 14px; }
.tag-group-name { font-size: 12px; color: #8b93a3; letter-spacing: .1em; display: block; margin-bottom: 8px; }
.tag-chips { display: flex; flex-wrap: wrap; gap: 6px; }
.tag-chip { padding: 6px 10px; border-radius: 999px; border: 1px solid rgba(255,255,255,.14); background: rgba(255,255,255,.05); color: #c6cddb; font-size: 12px; }
.tag-chip.on { background: rgba(240,179,92,.18); border-color: rgba(240,179,92,.6); color: #f0b35c; }
.tag-more { font-size: 12px; color: #f0b35c; background: transparent; border: 0; margin-top: 6px; padding: 4px 0; }
.tag-done { width: 100%; margin-top: 14px; padding: 10px; border-radius: 9px; background: #f0b35c; color: #221503; font-weight: 700; font-size: 14px; }
.tag-manage { width: 100%; margin-top: 8px; padding: 10px; border-radius: 9px; background: transparent; color: #e9edf4; border: 1px solid rgba(255,255,255,.25); font-size: 13px; }
.grid { display: flex; flex-wrap: wrap; gap: 12px; margin-top: 16px; }
.card { width: 46%; background: #10151f; border-radius: 10px; padding: 14px; box-sizing: border-box; }
.name { font-size: 14px; display: block; }
.hit { background: rgba(240,179,92,.45); border-radius: 3px; }
.meta { font-size: 12px; color: #8b93a3; display: block; margin-top: 6px; }
.err { color: #ff8a8a; font-size: 13px; display: block; margin-top: 12px; }
.empty { color: #5b6474; font-size: 13px; display: block; margin-top: 16px; }
</style>
