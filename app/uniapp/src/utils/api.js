// 登录信息只存在本机：uni.setStorageSync，点“清除登录信息”就全删。
// 用户名 = 网页开库页选的库名（name），密码 = 开库口令（pass），和网页一模一样。
// 服务器地址是 App 多出来的那一项，网页不用填，因为网页就是在服务器本机上打开的。

const KEY = "mixia_login";

export function normServer(s) {
  s = (s || "").trim().replace(/\/+$/, "");
  if (!s) return "";
  if (!/^https?:\/\//i.test(s)) s = "http://" + s;
  return s;
}

export function loadLogin() {
  try {
    return uni.getStorageSync(KEY) || {};
  } catch (e) {
    return {};
  }
}

export function saveLogin({ server, name, pass }) {
  uni.setStorageSync(KEY, { server: normServer(server), name, pass });
}

export function clearLogin() {
  try {
    uni.removeStorageSync(KEY);
  } catch (e) {}
}

// 试着连服务器：先问 /api/data，通了说明服务已经开着；
// 不通就按网页开库的办法 POST /_open（name + pass），等服务起来再问一次。
export async function tryLogin({ server, name, pass }) {
  server = normServer(server);
  if (!server || !name || !pass) throw new Error("服务器地址、用户名、密码都要填");
  const data = await getJson(server + "/api/data?limit=1");
  if (data) return true;
  await postOpen(server, name, pass);
  await sleep(2500);
  const data2 = await getJson(server + "/api/data?limit=1");
  if (!data2) throw new Error("连上了，但片库没起来：再等一下，或检查服务器上的库是不是开着");
  return true;
}

function getJson(url) {
  return new Promise((resolve) => {
    uni.request({
      url,
      method: "GET",
      timeout: 8000,
      success: (r) => resolve(r.statusCode === 200 ? r.data : null),
      fail: () => resolve(null),
    });
  });
}

function postOpen(server, name, pass) {
  return new Promise((resolve, reject) => {
    uni.request({
      url: server + "/_open",
      method: "POST",
      header: { "content-type": "application/x-www-form-urlencoded" },
      data: `name=${encodeURIComponent(name)}&pass=${encodeURIComponent(pass)}`,
      timeout: 8000,
      success: (r) => (r.statusCode === 200 ? resolve() : reject(new Error("开库失败：用户名或密码不对"))),
      fail: () => reject(new Error("连不上服务器：检查地址和 Wi-Fi，服务器和手机/电视要在同一个局域网")),
    });
  });
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

// 详情地址：合集条目自带 href（/s/<sid>），普通条目走 /r/<id>。
// /api/data 的条目字段是 t（标题）、cat、kind、thumb，不是 title/name。
export function detailUrl(server, v) {
  if (!v) return "";
  const p = v.href || (v.id > 0 ? "/r/" + v.id : "");
  return p ? normServer(server) + p : "";
}

// 搜到的词标出来：把标题切成 [{t, hit}]，页面用 v-for 画，hit 的那段加高亮样式。
// uni-app 的 <text> 里不能直接塞 <mark>，所以用切分，不拼 HTML。
export function splitHighlight(title, q) {
  const terms = (q || "").split(/\s+/).filter(Boolean);
  if (!terms.length) return [{ t: title || "", hit: false }];
  const lower = (title || "").toLowerCase();
  const hits = [];
  terms.forEach((term) => {
    let i = 0;
    const lt = term.toLowerCase();
    while (true) {
      const j = lower.indexOf(lt, i);
      if (j < 0) break;
      hits.push([j, j + term.length]);
      i = j + term.length;
    }
  });
  if (!hits.length) return [{ t: title || "", hit: false }];
  hits.sort((a, b) => a[0] - b[0]);
  const out = [];
  let pos = 0;
  hits.forEach(([s, e]) => {
    if (s < pos) return;
    if (s > pos) out.push({ t: title.slice(pos, s), hit: false });
    out.push({ t: title.slice(s, e), hit: true });
    pos = e;
  });
  if (pos < title.length) out.push({ t: title.slice(pos), hit: false });
  return out;
}

// 最近搜过的词：存在本机，最多 6 个。网页版用 localStorage，App 用 uni storage，键名一样的意思。
const RECENT_KEY = "mixia_recent_q";
export function getRecent() {
  try {
    return uni.getStorageSync(RECENT_KEY) || [];
  } catch (e) {
    return [];
  }
}
export function saveRecent(q) {
  if (!q) return;
  const list = [q].concat(getRecent().filter((x) => x !== q)).slice(0, 6);
  try {
    uni.setStorageSync(RECENT_KEY, list);
  } catch (e) {}
}

// 拉标签面板：/api/tags?size=200，回来是 {groups:[{code,name,tags:[[名,条数]]}]}。
// 首页的标签区默认收起，点开才拉（不进首页首屏，省一次请求）。
export function fetchTags(server, extra = "") {
  return new Promise((resolve, reject) => {
    uni.request({
      url: normServer(server) + "/api/tags" + extra,
      method: "GET",
      timeout: 10000,
      success: (r) => (r.statusCode === 200 ? resolve(r.data) : reject(new Error("拉标签失败"))),
      fail: () => reject(new Error("连不上服务器")),
    });
  });
}

// 首页共用：拉片库列表。电视页和手机页都调这个。
// 搜东西用 ?sq=关键词：sq 是服务端标题搜索的参数，q 是标签面板那边搜标签名的，别混了。
export function fetchData(server, extra = "") {
  return new Promise((resolve, reject) => {
    uni.request({
      url: normServer(server) + "/api/data" + extra,
      method: "GET",
      timeout: 10000,
      success: (r) => (r.statusCode === 200 ? resolve(r.data) : reject(new Error("拉片库失败"))),
      fail: () => reject(new Error("连不上服务器")),
    });
  });
}
