// OpenCode & Magpie provider plugin for Baidu DuMate (百度搭子 / qianfan-desktop).
//
// 登录方式（全零 Playwright 依赖，多账号独立 uid 防覆盖）：
//   1. browserAuto   — 零依赖原生 CDP 启动隔离临时浏览器打开百度云登录页，用户完成
//                      扫码/密码登录后自动抓取含 httpOnly 的完整 Cookie 并关闭窗口（推荐，支持多账号）。
//   2. defaultSwitch — 调用系统默认浏览器打开登录/切换页（已有账号自动先清百度会话），
//                      自动扫描可读浏览器 Cookie（Firefox/macOS/Linux），也可直接粘贴 Cookie/JSON。
//   3. desktop       — 只读复用本机百度搭子桌面端（qianfan-desktop-app/auth.json + .cookie-key），
//                      识别全部已登录个人版账号（多账号时弹出选择器），refresh 严格按 uid 匹配绝不串号。
//   4. manual        — 手动粘贴请求头 Cookie 或 Cookie-Editor JSON 数组。
//
// 聊天转发仅直连 https://dumate-svc.baidu.com/gateway/apis/v1/chat/completions（禁止重定向），
// 按会话自动向 /api/dumate/app/token/get 换取 gateway token；支持额度查询与每日签到。

import { createDecipheriv, createHash, pbkdf2Sync, randomBytes } from "node:crypto"
import { execFile, spawn } from "node:child_process"
import { createServer } from "node:http"
import { copyFileSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import { join } from "node:path"
import { desktopUserDataDir } from "./paths.mjs"
import { loadModels } from "./models.mjs"
import { normalizeReasoningBody } from "./reasoning.mjs"

const PROVIDER_ID = "dumate"
const PROVIDER_NAME = "百度搭子Dumate"

const CONSOLE_BASE = "https://console.bce.baidu.com"
const CONSOLE_HOST = "console.bce.baidu.com"
const LOGIN_URL = "https://login.bce.baidu.com/?from=oa_dumate&redirect=https%3A%2F%2Fconsole.bce.baidu.com%2Fdumate"
const PASSPORT_LOGOUT_URL = `https://passport.baidu.com/?logout&tpl=bceplat&u=${encodeURIComponent(LOGIN_URL)}`
const BCE_LOGOUT_URL = `https://login.bce.baidu.com/logout?redirect=${encodeURIComponent(`${CONSOLE_BASE}/dumate`)}`
const GATEWAY_BASE = "https://dumate-svc.baidu.com/gateway/apis/v1"

const START_PATH = "/oauth/start"
const PICK_PATH = "/desktop/pick"
const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) DuMate/1.0.82 Chrome/130.0.0.0 Electron/33.0.0 Safari/537.36"

const TOKEN_TTL_MS = 60 * 60 * 1000 // refresh token hourly; server gives ~14h
const SESSION_COOKIE_NAMES = ["bce-sessionid", "bce-long-term-sessionid"]
const SESSION_COOKIE_HINT = "bce-sessionid 或 bce-long-term-sessionid"
const ALLOWED_COOKIE_DOMAINS = ["baidu.com", "bce.baidu.com", "dumate.cn"]
const EXPIRED_API_CODES = new Set([10001, 10006])
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

// Fallback model catalog (gateway has no /models endpoint).
const FALLBACK_MODELS = [
  { id: "model-text", name: "DuMate Auto (智能路由)", context: 192_000, output: 128_000, reasoning: true },
  { id: "dm-auto-model/text.L0", name: "DuMate Auto L0", context: 192_000, output: 128_000, reasoning: true },
]

// ---- Icon helpers (read-only) ----------------------------------------------

const MAX_ICON_URI = 1024 * 1024

function pngDataUri(buf) {
  if (!buf?.length) return ""
  if (!(buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47)) return ""
  const encoded = buf.toString("base64")
  if (encoded.length + 32 > MAX_ICON_URI) return ""
  return `data:image/png;base64,${encoded}`
}

function iconFromPluginDir() {
  try {
    return pngDataUri(readFileSync(new URL("./icon.png", import.meta.url)))
  } catch {
    return ""
  }
}

function iconFromDesktopApp() {
  try {
    const installJson = JSON.parse(readFileSync(join(desktopUserDataDir(), "install.json"), "utf8"))
    const installDir = String(installJson?.installDir ?? "").trim()
    if (!installDir) return ""
    for (const name of ["256x256.png", "128x128.png", "512x512.png"]) {
      try {
        const uri = pngDataUri(readFileSync(join(installDir, "program", "resources", "resources", "icons", name)))
        if (uri) return uri
      } catch {}
    }
  } catch {}
  return ""
}

function iconFromBundle() {
  try {
    const svg = readFileSync(new URL("./icon.svg", import.meta.url), "utf8")
    if (!svg.trim()) return ""
    return `data:image/svg+xml;base64,${Buffer.from(svg).toString("base64")}`
  } catch {
    return ""
  }
}

const pluginIcon = iconFromPluginDir() || iconFromDesktopApp() || iconFromBundle()

// ---- DuMate desktop login files (read-only, multi-profile aware) -----------

function decryptDesktopCookieField(encryptedField, key) {
  if (typeof encryptedField !== "string" || !encryptedField || !key || key.length !== 32) return null
  try {
    const buf = Buffer.from(encryptedField, "base64")
    if (buf.length < 28) return null
    // Cipher layout (verified against real auth.json): iv(12) + tag(16) + ct
    const decipher = createDecipheriv("aes-256-gcm", key, buf.subarray(0, 12))
    decipher.setAuthTag(buf.subarray(12, 28))
    const plain = Buffer.concat([decipher.update(buf.subarray(28)), decipher.final()]).toString("utf8")
    const arr = JSON.parse(plain)
    return Array.isArray(arr) && arr.length ? arr : null
  } catch {
    return null
  }
}

function filterValidDesktopCookies(cookies, nowSec = Date.now() / 1000) {
  return (Array.isArray(cookies) ? cookies : []).filter(
    (c) => c && c.name && (!c.expirationDate || Number(c.expirationDate) > nowSec),
  )
}

function readDesktopAuthStore() {
  try {
    const dir = desktopUserDataDir()
    const authPath = join(dir, "auth.json")
    const keyPath = join(dir, ".cookie-key")
    const st = statSync(authPath)
    if (!st.isFile() || st.size <= 0 || st.size > 1024 * 1024) return null
    const auth = JSON.parse(readFileSync(authPath, "utf8"))
    const key = readFileSync(keyPath)
    if (key.length !== 32) return null
    return { auth, key }
  } catch {
    return null
  }
}

/** 读取百度搭子桌面端（qianfan-desktop-app/auth.json）全部可用的个人版账号条目。 */
function readDesktopProfiles() {
  const store = readDesktopAuthStore()
  if (!store) return []
  const { auth, key } = store
  const profiles = Array.isArray(auth?.accountProfiles) ? auth.accountProfiles : []
  const out = []

  if (profiles.length) {
    for (const p of profiles) {
      if (!p || (p.loginType && p.loginType !== "bce")) continue
      const isActive = Boolean(auth.activeProfileId && p.profileId === auth.activeProfileId)
      const enc = p.encryptedCookies || (isActive ? auth.cookies : "")
      const rawCookies = decryptDesktopCookieField(enc, key)
      if (!rawCookies) continue
      const cookies = filterValidDesktopCookies(rawCookies)
      if (!cookies.length) continue
      const uid = String(p.bceAccountId ?? p.bceUserId ?? "").trim()
      out.push({
        cookies,
        accountId: String(p.bceAccountId ?? ""),
        uid,
        name: String(p.displayName ?? ""),
        profileId: String(p.profileId ?? ""),
        active: isActive,
        source: "desktop",
      })
    }
  }

  if (!out.length && typeof auth?.cookies === "string" && auth.cookies) {
    const rawCookies = decryptDesktopCookieField(auth.cookies, key)
    if (rawCookies) {
      const cookies = filterValidDesktopCookies(rawCookies)
      if (cookies.length) {
        const profile = profiles.find((p) => p?.profileId === auth.activeProfileId) ?? profiles[0] ?? null
        const uid = String(profile?.bceAccountId ?? profile?.bceUserId ?? "").trim()
        out.push({
          cookies,
          accountId: String(profile?.bceAccountId ?? ""),
          uid,
          name: String(profile?.displayName ?? ""),
          profileId: String(profile?.profileId ?? auth?.activeProfileId ?? ""),
          active: true,
          source: "desktop",
        })
      }
    }
  }
  return out
}

/** 保持向后兼容（含 tests/desktop-paths.test.mjs [P1]-[P7] 断言）：返回当前激活的桌面端登录态。 */
function readDesktopLogin() {
  const list = readDesktopProfiles()
  if (!list.length) return null
  const picked = list.find((p) => p.active) ?? list[0]
  return {
    cookies: picked.cookies,
    accountId: picked.accountId,
    name: picked.name,
    ...(picked.uid ? { uid: picked.uid } : {}),
    ...(picked.profileId ? { profileId: picked.profileId } : {}),
    source: "desktop",
  }
}

// ---- Cookie helpers --------------------------------------------------------

function cookieDomainMatch(domainValue, hostname) {
  if (!domainValue) return true
  const domain = String(domainValue).replace(/^\./, "").toLowerCase()
  const host = String(hostname).toLowerCase()
  return host === domain || host.endsWith("." + domain)
}

function buildCookieHeader(cookies, hostname) {
  const matched = (Array.isArray(cookies) ? cookies : []).filter((c) => cookieDomainMatch(c?.domain, hostname))
  return matched
    .map((c) => {
      let val = String(c.value ?? "").replace(/^["']+|["']+$/g, "")
      if (/[:|;=\s]/.test(val)) val = `"${val}"`
      return `${c.name}=${val}`
    })
    .join("; ")
}

function extractCsrfToken(cookies, hostname) {
  const hit = (Array.isArray(cookies) ? cookies : []).find(
    (c) => c?.name === "bce-user-info" && c?.domain && cookieDomainMatch(c.domain, hostname),
  )
  return hit ? String(hit.value ?? "").replace(/^["']+|["']+$/g, "") : ""
}

function normalizeCookieInput(raw) {
  let s = String(raw ?? "").trim()
  s = s.replace(/^cookie:\s*/i, "").trim()
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) s = s.slice(1, -1).trim()
  return s
}

/**
 * 解析 Cookie 字符串或 Cookie-Editor JSON 数组。
 * - 原样字符串：保留 `name=value`（去掉换行与 `Cookie:` 前缀），默认域设为 `.baidu.com`。
 * - JSON 数组：筛选未过期且属于 `.baidu.com`/`.bce.baidu.com`/`.dumate.cn` 的条目。
 */
function parseCookieString(raw) {
  if (Array.isArray(raw)) return filterBaiduCookies(raw)
  const text = normalizeCookieInput(raw)
  if (!text) return []
  if (text.startsWith("[") || text.startsWith("{")) {
    try {
      const parsed = JSON.parse(text)
      const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.cookies) ? parsed.cookies : []
      return filterBaiduCookies(list)
    } catch {
      return []
    }
  }
  const out = []
  for (const part of text.replace(/[\r\n]+/g, "; ").split(/;\s*/)) {
    const idx = part.indexOf("=")
    if (idx <= 0) continue
    const name = part.slice(0, idx).trim()
    let value = part.slice(idx + 1).trim()
    if (!name) continue
    if (value.startsWith('"') && value.endsWith('"')) value = value.slice(1, -1)
    out.push({ name, value, domain: ".baidu.com" })
  }
  return out
}

function filterBaiduCookies(rawCookies, nowMs = Date.now()) {
  const out = []
  const seen = new Set()
  for (const c of Array.isArray(rawCookies) ? rawCookies : []) {
    const name = String(c?.name ?? "").trim()
    const value = String(c?.value ?? "")
    if (!name || !value) continue
    const expSec = Number(c?.expires ?? c?.expirationDate ?? 0)
    if (Number.isFinite(expSec) && expSec > 0 && expSec * 1000 <= nowMs) continue
    const domain = String(c?.domain ?? c?.host ?? c?.host_key ?? ".baidu.com").trim() || ".baidu.com"
    const bare = domain.replace(/^\./, "").toLowerCase()
    if (!ALLOWED_COOKIE_DOMAINS.some((root) => bare === root || bare.endsWith("." + root))) continue
    const key = `${name}\u0000${bare}`
    if (seen.has(key)) continue
    seen.add(key)
    out.push({ name, value, domain })
  }
  return out
}

function hasRequiredCookies(cookies) {
  const list = Array.isArray(cookies) ? cookies : []
  return SESSION_COOKIE_NAMES.some((n) => list.some((c) => c?.name === n && c?.value))
}

function parseSetCookieHeaders(headers) {
  const rawList = typeof headers?.getSetCookie === "function" ? headers.getSetCookie() : []
  if (!Array.isArray(rawList) || !rawList.length) return []
  const out = []
  for (const line of rawList) {
    const parts = String(line ?? "").split(";")
    const kv = parts[0] ?? ""
    const eq = kv.indexOf("=")
    if (eq <= 0) continue
    const name = kv.slice(0, eq).trim()
    let value = kv.slice(eq + 1).trim()
    if (!name || !value) continue
    if (value.startsWith('"') && value.endsWith('"')) value = value.slice(1, -1)
    let domain = ".bce.baidu.com"
    for (const attr of parts.slice(1)) {
      const m = /^\s*domain\s*=\s*(.+)\s*$/i.exec(attr)
      if (m && m[1]) { domain = m[1].trim(); break }
    }
    out.push({ name, value, domain })
  }
  return filterBaiduCookies(out)
}

function mergeCookies(baseCookies, extraCookies) {
  const base = Array.isArray(baseCookies) ? baseCookies : []
  const extra = Array.isArray(extraCookies) ? extraCookies : []
  if (!extra.length) return base
  return filterBaiduCookies([...extra, ...base])
}

function uidOf(a) {
  return String(a?.uid || a?.bceAccountId || "").trim()
}

function successOf({ cookies, info = null, desktop = null, source = "browser", profileId = "", name = "", accountId = "" } = {}) {
  const header = cookies.map((c) => `${c.name}=${c.value}`).join("; ")
  const uid = String(info?.bceAccountId ?? info?.userId ?? desktop?.uid ?? desktop?.accountId ?? "").trim()
  const displayName = String(info?.displayName ?? desktop?.name ?? name ?? "").trim()
  const resolvedAccountId = displayName || uid || accountId || PROVIDER_NAME
  const pid = String(profileId || desktop?.profileId || "").trim()
  return {
    type: "success",
    access: "cookie:" + header,
    refresh: "",
    expires: 0,
    source,
    accountId: resolvedAccountId,
    ...(uid ? { uid, bceAccountId: uid } : {}),
    ...(pid ? { profileId: pid } : {}),
    name: displayName,
    cookies,
  }
}

function matchesDesktopProfile(profile, auth) {
  if (!profile || !auth) return false
  const authUid = uidOf(auth)
  const profUid = uidOf(profile)
  if (auth.profileId && profile.profileId) {
    if (auth.profileId !== profile.profileId) return false
    return !(authUid && profUid && authUid !== profUid)
  }
  if (authUid && profUid) return authUid === profUid
  if (auth.accountId && profile.accountId && auth.accountId !== PROVIDER_NAME) return auth.accountId === profile.accountId
  if (!authUid && !auth.profileId && (!auth.accountId || auth.accountId === PROVIDER_NAME)) {
    return !profUid && !profile.profileId
  }
  return false
}

// ---- Text safety & budgets -------------------------------------------------

const cardText = (value, max = 200) => {
  const cleaned = String(value ?? "")
    // eslint-disable-next-line no-control-regex
    .replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, " ")
    .trim()
  const points = Array.from(cleaned)
  return points.length > max ? points.slice(0, max).join("") : cleaned
}

const CHECKIN_BUDGET_MS = 25 * 1000

// ---- Console API -----------------------------------------------------------

function consoleError(payload, fallback) {
  const msg = typeof payload?.message === "string" ? payload.message : JSON.stringify(payload?.message ?? "")
  const err = new Error(`DuMate 接口错误: ${msg || fallback}`)
  if (EXPIRED_API_CODES.has(payload?.code) || /登录凭证|重新登录|login|expired/i.test(msg)) err.signIn = "expired"
  return err
}

function htmlSignInError() {
  const err = new Error("DuMate 登录态已失效（接口返回登录页），请重新登录")
  err.signIn = "expired"
  return err
}

async function consoleRequest(path, init) {
  const res = await fetch(`${CONSOLE_BASE}${path}`, {
    redirect: "error",
    signal: AbortSignal.timeout(20_000),
    ...init,
  })
  if (res.status >= 300 && res.status < 400) throw htmlSignInError()
  const text = await res.text()
  let payload = null
  try { payload = JSON.parse(text) } catch {}
  if (payload === null || typeof payload !== "object") {
    if (/登录|login|<!DOCTYPE|<html/i.test(text.slice(0, 500))) throw htmlSignInError()
    throw new Error(`DuMate console HTTP ${res.status} 非 JSON 响应`)
  }
  if (!res.ok) throw new Error(`DuMate console HTTP ${res.status}`)
  if (payload?.code !== 0 || payload?.success === false) throw consoleError(payload, `code=${payload?.code}`)
  return { result: payload?.result, setCookies: parseSetCookieHeaders(res.headers) }
}

async function consoleGet(path, cookieStr) {
  const { result } = await consoleRequest(path, {
    headers: {
      Cookie: cookieStr,
      "User-Agent": UA,
      Accept: "application/json",
      Referer: `${CONSOLE_BASE}/`,
    },
  })
  return result
}

async function consolePost(path, body, cookies) {
  const cookieStr = buildCookieHeader(cookies, CONSOLE_HOST)
  const csrftoken = extractCsrfToken(cookies, CONSOLE_HOST)
  const { result } = await consoleRequest(path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Requested-With": "XMLHttpRequest",
      Origin: CONSOLE_BASE,
      Referer: `${CONSOLE_BASE}/`,
      Cookie: cookieStr,
      csrftoken,
      "User-Agent": UA,
      Accept: "application/json",
    },
    body: JSON.stringify(body ?? {}),
  })
  return result
}

async function validateConsoleSession(cookies) {
  const header = buildCookieHeader(cookies, CONSOLE_HOST)
  const { result, setCookies } = await consoleRequest("/api/dumate/user/info", {
    redirect: "manual",
    headers: {
      Cookie: header,
      "User-Agent": UA,
      Accept: "application/json",
      Referer: `${CONSOLE_BASE}/`,
    },
  })
  return { info: result, cookies: mergeCookies(cookies, setCookies) }
}

// ---- Gateway token (single-flight cache) -----------------------------------

const tokenCache = new Map() // cookieHeader -> { token, expiresAt }

async function fetchGatewayToken(cookieHeader) {
  const cached = tokenCache.get(cookieHeader)
  if (cached && Date.now() < cached.expiresAt - 5 * 60_000) return cached
  let pending = tokenCache.get(cookieHeader + "\u0000pending")
  if (!pending) {
    pending = (async () => {
      const result = await consoleGet("/api/dumate/app/token/get", cookieHeader)
      const token = String(result?.token ?? "")
      if (!token) throw new Error("DuMate 未返回 gateway token")
      const expiresAt = result?.expired_at ? Date.parse(result.expired_at) : Date.now() + TOKEN_TTL_MS
      return { token, expiresAt: Number.isFinite(expiresAt) && expiresAt > Date.now() ? expiresAt : Date.now() + TOKEN_TTL_MS }
    })().finally(() => tokenCache.delete(cookieHeader + "\u0000pending"))
    tokenCache.set(cookieHeader + "\u0000pending", pending)
  }
  const next = await pending
  tokenCache.set(cookieHeader, next)
  return next
}

// ---- 本机浏览器检测、零依赖 CDP 自动抓 Cookie、可读 Cookie 库找回 ------------

function execText(file, args, timeout = 4000) {
  return new Promise((resolve) => {
    execFile(file, args, { timeout, encoding: "utf8", windowsHide: true }, (err, stdout) => {
      resolve(err ? "" : String(stdout ?? "").trim())
    })
  })
}

async function findBrowserExecutables() {
  const explicit = String(process.env.DUMATE_CHROME_PATH ?? process.env.DUMATE_BROWSER_PATH ?? "").trim()
  const byFamily = { edge: [], chrome: [], brave: [], chromium: [] }
  if (process.platform === "win32") {
    const roots = [process.env["PROGRAMFILES(X86)"], process.env.PROGRAMFILES, process.env.LOCALAPPDATA].filter(Boolean)
    for (const r of roots) {
      byFamily.edge.push(join(r, "Microsoft", "Edge", "Application", "msedge.exe"))
      byFamily.chrome.push(join(r, "Google", "Chrome", "Application", "chrome.exe"))
      byFamily.brave.push(join(r, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"))
    }
  } else if (process.platform === "darwin") {
    byFamily.edge.push("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge")
    byFamily.chrome.push("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    byFamily.brave.push("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser")
    byFamily.chromium.push("/Applications/Chromium.app/Contents/MacOS/Chromium")
  } else {
    byFamily.edge.push("/usr/bin/microsoft-edge")
    byFamily.chrome.push("/usr/bin/google-chrome", "/usr/bin/google-chrome-stable")
    byFamily.chromium.push("/usr/bin/chromium", "/usr/bin/chromium-browser")
    byFamily.brave.push("/usr/bin/brave-browser")
  }
  const order = ["edge", "chrome", "brave", "chromium"]
  const out = explicit ? [explicit] : []
  for (const fam of order) out.push(...(byFamily[fam] || []))
  return out.filter((p) => {
    try {
      return existsSync(p)
    } catch {
      return false
    }
  })
}

async function openCdpWebSocket(wsUrl) {
  const WS = globalThis.WebSocket
  if (typeof WS !== "function") throw new Error("当前运行时不支持 WebSocket")
  const ws = new WS(wsUrl)
  let seq = 0
  const pending = new Map()
  ws.addEventListener("message", (ev) => {
    try {
      const msg = JSON.parse(String(ev.data))
      if (msg.id && pending.has(msg.id)) {
        const p = pending.get(msg.id)
        pending.delete(msg.id)
        p(msg)
      }
    } catch {}
  })
  await new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("CDP 连接超时")), 8000)
    ws.addEventListener("open", () => { clearTimeout(t); resolve() }, { once: true })
    ws.addEventListener("error", () => { clearTimeout(t); reject(new Error("无法连接到浏览器调试端口")) }, { once: true })
  })
  return {
    send(method, params = {}) {
      return new Promise((resolve, reject) => {
        const id = ++seq
        const t = setTimeout(() => { pending.delete(id); reject(new Error(`CDP ${method} 超时`)) }, 8000)
        pending.set(id, (msg) => {
          clearTimeout(t)
          if (msg.error) reject(new Error(msg.error.message || `CDP ${method} error`))
          else resolve(msg.result)
        })
        ws.send(JSON.stringify({ id, method, params }))
      })
    },
    close() {
      try {
        ws.close()
      } catch {}
    },
  }
}

async function killProcessTree(child) {
  if (!child) return
  if (process.platform === "win32" && child.pid) {
    await new Promise((resolve) => {
      try {
        execFile("taskkill", ["/pid", String(child.pid), "/T", "/F"], { timeout: 4000, windowsHide: true }, () => resolve())
      } catch {
        resolve()
      }
    })
  }
  try {
    if (!child.killed) child.kill()
  } catch {}
}

async function launchIsolatedCdpBrowser(url, signal) {
  if (process.env.DUMATE_NO_BROWSER === "1") throw new Error("DUMATE_NO_BROWSER=1，禁止启动本机浏览器")
  const bins = await findBrowserExecutables()
  if (!bins.length) throw new Error("未找到可用的本机 Edge / Chrome / Chromium 浏览器")
  const profileDir = mkdtempSync(join(tmpdir(), "dumate-cdp-"))
  let child = null
  let exited = false
  let spawnErr = null
  let cdp = null
  let preferPageTarget = false

  const closeCdp = () => {
    try {
      cdp?.close?.()
    } catch {}
    cdp = null
  }

  const cleanup = async () => {
    closeCdp()
    await sleep(100)
    await killProcessTree(child)
    await sleep(250)
    for (let i = 0; i < 8; i++) {
      try {
        rmSync(profileDir, { recursive: true, force: true })
        break
      } catch {
        await sleep(300)
      }
    }
  }

  try {
    const args = [
      `--user-data-dir=${profileDir}`,
      "--remote-debugging-port=0",
      "--remote-debugging-address=127.0.0.1",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-sync",
      "--disable-default-apps",
      "--disable-background-networking",
      "--disable-component-update",
      "--disable-extensions",
      "--disable-features=Translate,OptimizationHints,MediaRouter,DialMediaRouteProvider",
      "--new-window",
      `--crash-dumps-dir=${tmpdir()}`,
      url,
    ]
    child = spawn(bins[0], args, { stdio: ["ignore", "ignore", "ignore"], detached: true, windowsHide: false })
    child.unref?.()
    child.on("error", (e) => { spawnErr = e })
    child.on("exit", () => { exited = true })
    const portFile = join(profileDir, "DevToolsActivePort")
    const deadline = Date.now() + 20_000
    let port = 0
    let browserWsPath = ""
    while (Date.now() < deadline && !port) {
      if (signal?.aborted) throw new Error("DuMate 登录已取消")
      if (spawnErr) throw spawnErr
      if (exited) throw new Error("浏览器在启动完成前已关闭")
      try {
        const lines = readFileSync(portFile, "utf8").split(/\r?\n/)
        const parsed = Number(lines[0])
        if (Number.isInteger(parsed) && parsed > 0) {
          port = parsed
          browserWsPath = String(lines[1] || "").trim()
          break
        }
      } catch {}
      await sleep(200)
    }
    if (!port) throw new Error("浏览器调试端口启动超时")

    return {
      isClosed: () => exited,
      async readCookies() {
        if (exited) return []
        if (!cdp) {
          let wsUrl = !preferPageTarget && browserWsPath ? `ws://127.0.0.1:${port}${browserWsPath}` : ""
          let useStorage = Boolean(wsUrl)
          if (!wsUrl) {
            try {
              const list = await (await fetch(`http://127.0.0.1:${port}/json/list`, { signal: AbortSignal.timeout(3000) })).json()
              const pages = Array.isArray(list) ? list.filter((t) => t.type === "page" && t.webSocketDebuggerUrl) : []
              const page = pages.find((t) => /^https?:\/\//i.test(t.url || "")) || pages[0]
              if (page?.webSocketDebuggerUrl) {
                wsUrl = page.webSocketDebuggerUrl
                useStorage = false
              }
            } catch {}
          }
          if (!wsUrl) return []
          cdp = await openCdpWebSocket(wsUrl)
          cdp._useStorage = useStorage
        }
        try {
          const res = await cdp.send(cdp._useStorage ? "Storage.getCookies" : "Network.getAllCookies")
          return filterBaiduCookies(res?.cookies)
        } catch {
          if (cdp?._useStorage) preferPageTarget = true
          closeCdp()
          return []
        }
      },
      close: cleanup,
    }
  } catch (e) {
    await cleanup()
    throw e
  }
}

/**
 * 自动浏览器登录（推荐）：零依赖启动隔离临时浏览器访问百度登录页，
 * 轮询 CDP 自动捕获含 httpOnly 的完整 Cookie 并关闭窗口；每次全新临时目录，多账号完全不串号。
 */
async function browserAutoSignIn(opts = {}) {
  const timeoutMs = Number(opts.timeoutMs) || 5 * 60_000
  const pollMs = Number(opts.pollIntervalMs) || 1200
  const probeRetryMs = Number(opts.probeRetryMs) || 3000
  const customLauncher = typeof opts.launchBrowser === "function" ? opts.launchBrowser : null
  const launcher = customLauncher || launchIsolatedCdpBrowser
  const onSuccess = typeof opts.onSuccess === "function" ? opts.onSuccess : null
  const outerSignal = opts.signal

  if (outerSignal?.aborted) {
    return {
      url: "",
      instructions: "",
      method: "auto",
      callback: async () => ({ type: "failed", error: "DuMate 登录已取消" }),
    }
  }

  // 默认启动路径在 authorize() 即快速校验浏览器可用性，避免没有安装 Chrome/Edge 时还提示「已打开」
  if (!customLauncher) {
    if (process.env.DUMATE_NO_BROWSER === "1") {
      return {
        url: "",
        instructions: "",
        method: "auto",
        callback: async () => ({
          type: "failed",
          error: "DUMATE_NO_BROWSER=1，禁止启动本机浏览器；请改用「手动粘贴 Cookie / JSON」",
        }),
      }
    }
    const bins = await findBrowserExecutables()
    if (!bins.length) {
      return {
        url: "",
        instructions: "",
        method: "auto",
        callback: async () => ({
          type: "failed",
          error: "未找到可用的本机 Edge / Chrome / Chromium 浏览器；可改用「系统默认浏览器 / 切换新账号」或「手动粘贴 Cookie / JSON」",
        }),
      }
    }
  }

  let browser = null
  let cleaned = false
  const launchAbort = new AbortController()
  const onOuterAbortLaunch = () => launchAbort.abort()
  outerSignal?.addEventListener?.("abort", onOuterAbortLaunch, { once: true })

  // 不在 authorize() 内阻塞等待浏览器冷启动写 DevToolsActivePort，防止宿主 RPC 超时
  const browserPromise = Promise.resolve().then(() => launcher(LOGIN_URL, launchAbort.signal))
  browserPromise.then(
    (b) => {
      browser = b
      if (cleaned) {
        try { void b?.close?.() } catch {}
      }
    },
    () => {},
  )

  const closeBrowser = async () => {
    if (cleaned) return
    cleaned = true
    launchAbort.abort()
    outerSignal?.removeEventListener?.("abort", onOuterAbortLaunch)
    const target = browser || (await browserPromise.catch(() => null))
    try {
      await target?.close?.()
    } catch {}
  }

  return {
    url: "",
    opened: true,
    instructions: "已在隔离的本机浏览器窗口打开百度搭子登录页：扫码或输入账号完成登录后会自动捕获 Cookie 并关闭窗口，无需手动 F12 复制。",
    method: "auto",
    async callback(_code, cbOpts = {}) {
      const sig = cbOpts?.signal
      if (sig?.aborted || outerSignal?.aborted) {
        await closeBrowser()
        return { type: "failed", error: "DuMate 登录已取消" }
      }
      const onAbort = () => { void closeBrowser() }
      sig?.addEventListener?.("abort", onAbort, { once: true })
      outerSignal?.addEventListener?.("abort", onAbort, { once: true })

      try {
        try {
          browser = await browserPromise
        } catch (e) {
          return {
            type: "failed",
            error: `未能启动本机自动捕获浏览器（${e?.message ?? e}）；可改用「系统默认浏览器 / 切换新账号」或「手动粘贴 Cookie / JSON」`,
          }
        }

        const deadline = Date.now() + timeoutMs
        let firstSessionWithoutCsrfAt = 0
        let lastProbedHash = ""
        let lastProbedAt = 0
        let lastProbeError = ""

        while (Date.now() < deadline) {
          if (sig?.aborted || outerSignal?.aborted) {
            return { type: "failed", error: "DuMate 登录已取消" }
          }
          if (browser?.isClosed?.()) {
            const detail = lastProbeError ? `（最近验证提示：${lastProbeError}）` : ""
            return { type: "failed", error: `登录窗口已关闭，未检测到完整的百度登录状态${detail}` }
          }
          const rawCookies = await browser.readCookies().catch(() => [])
          const cookies = filterBaiduCookies(rawCookies)
          if (hasRequiredCookies(cookies)) {
            const hasCsrf = cookies.some((c) => c.name === "bce-user-info" && c.value)
            if (!hasCsrf) {
              if (!firstSessionWithoutCsrfAt) firstSessionWithoutCsrfAt = Date.now()
              // 等 console SPA 完成首次响应把 bce-user-info 写入后再校验（最多等 2.5s）
              if (Date.now() - firstSessionWithoutCsrfAt < 2500) {
                await sleep(Math.min(pollMs, 600))
                continue
              }
            }
            const header = buildCookieHeader(cookies, CONSOLE_HOST)
            const hash = createHash("sha256").update(header).digest("hex")
            if (hash !== lastProbedHash || Date.now() - lastProbedAt >= probeRetryMs) {
              lastProbedHash = hash
              lastProbedAt = Date.now()
              try {
                const { info, cookies: verifiedCookies } = await validateConsoleSession(cookies)
                const res = successOf({ cookies: verifiedCookies, info, source: "browser" })
                onSuccess?.(res)
                return res
              } catch (e) {
                lastProbeError = cardText(e?.message ?? e)
              }
            }
          }
          await sleep(pollMs)
        }
        const detail = lastProbeError ? `（最近验证提示：${lastProbeError}）` : ""
        return { type: "failed", error: `DuMate 浏览器登录等待超时（5 分钟）${detail}，请重试` }
      } finally {
        sig?.removeEventListener?.("abort", onAbort)
        outerSignal?.removeEventListener?.("abort", onAbort)
        await closeBrowser()
      }
    },
  }
}

// ---- 系统默认浏览器引导（多账号清会话 + 自动尝试读取本机可读 Cookie 库）----

async function openReadonlySqlite(file) {
  try {
    const { Database } = await import("bun:sqlite")
    const db = new Database(file, { readonly: true })
    return { all: (sql) => db.query(sql).all(), close: () => db.close() }
  } catch {}
  try {
    const { DatabaseSync } = await import("node:sqlite")
    const db = new DatabaseSync(file, { readOnly: true })
    return { all: (sql) => db.prepare(sql).all(), close: () => db.close() }
  } catch {}
  return null
}

async function copySqliteAndQuery(file, sql) {
  const dir = mkdtempSync(join(tmpdir(), "dumate-sq-"))
  const copy = join(dir, "db.sqlite")
  let db = null
  try {
    copyFileSync(file, copy)
    for (const ext of ["-wal", "-shm"]) {
      if (existsSync(file + ext)) copyFileSync(file + ext, copy + ext)
    }
    db = await openReadonlySqlite(copy)
    return db ? db.all(sql) : []
  } catch {
    return []
  } finally {
    try { db?.close?.() } catch {}
    try { rmSync(dir, { recursive: true, force: true }) } catch {}
  }
}

async function windowsDpapiUnprotect(encryptedKeyB64) {
  if (process.platform !== "win32" || !encryptedKeyB64) return null
  const raw = Buffer.from(encryptedKeyB64, "base64")
  if (raw.subarray(0, 5).toString("latin1") !== "DPAPI") return null
  const enc = raw.subarray(5).toString("base64")
  const ps = `Add-Type -AssemblyName System.Security; $b=[Convert]::FromBase64String('${enc}'); $d=[System.Security.Cryptography.ProtectedData]::Unprotect($b,$null,'CurrentUser'); [Convert]::ToBase64String($d)`
  const out = await execText("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", ps], 6000)
  return out ? Buffer.from(out, "base64") : null
}

function decryptChromiumCookieValue(masterKey, rawValue, hostKey, plainValue, platform = process.platform) {
  if (typeof plainValue === "string" && plainValue) return plainValue
  if (!rawValue || !rawValue.length || !masterKey) return ""
  const buf = Buffer.isBuffer(rawValue) ? rawValue : Buffer.from(rawValue)
  const head = buf.subarray(0, 3).toString("latin1")
  if (head === "v20") return ""
  if (head !== "v10" && head !== "v11") return buf.toString("utf8")
  try {
    let plain
    if (platform === "win32") {
      if (buf.length < 31) return ""
      const iv = buf.subarray(3, 15)
      const data = buf.subarray(15, buf.length - 16)
      const tag = buf.subarray(buf.length - 16)
      const decipher = createDecipheriv("aes-256-gcm", masterKey, iv)
      decipher.setAuthTag(tag)
      plain = Buffer.concat([decipher.update(data), decipher.final()])
    } else {
      const decipher = createDecipheriv("aes-128-cbc", masterKey, Buffer.alloc(16, 0x20))
      plain = Buffer.concat([decipher.update(buf.subarray(3)), decipher.final()])
    }
    if (plain.length >= 32 && hostKey) {
      const digest = createHash("sha256").update(String(hostKey)).digest()
      if (plain.subarray(0, 32).equals(digest)) plain = plain.subarray(32)
    }
    return plain.toString("utf8")
  } catch {
    return ""
  }
}

async function discoverLocalBaiduCookies() {
  const candidates = []
  // Firefox 明文 cookies.sqlite（全平台可直接读取）
  const ffRoots = process.platform === "win32" && process.env.APPDATA
    ? [join(process.env.APPDATA, "Mozilla", "Firefox", "Profiles")]
    : process.platform === "darwin"
      ? [join(homedir(), "Library", "Application Support", "Firefox", "Profiles")]
      : [join(homedir(), ".mozilla", "firefox")]
  for (const root of ffRoots) {
    if (!existsSync(root)) continue
    try {
      for (const ent of readdirSync(root, { withFileTypes: true })) {
        if (!ent.isDirectory()) continue
        const dbFile = join(root, ent.name, "cookies.sqlite")
        if (!existsSync(dbFile)) continue
        const rows = await copySqliteAndQuery(
          dbFile,
          "SELECT host, name, value, expiry FROM moz_cookies WHERE host LIKE '%baidu.com%' OR host LIKE '%dumate.cn%'",
        )
        const cookies = filterBaiduCookies(rows.map((r) => ({ name: r.name, value: r.value, domain: r.host, expires: r.expiry })))
        if (hasRequiredCookies(cookies)) candidates.push(cookies)
      }
    } catch {}
  }

  // macOS / Linux / 非 v20 的 Chromium profile
  const roots = process.platform === "darwin"
    ? [
        { dir: join(homedir(), "Library", "Application Support", "Microsoft Edge"), svc: "Microsoft Edge Safe Storage" },
        { dir: join(homedir(), "Library", "Application Support", "Google", "Chrome"), svc: "Chrome Safe Storage" },
        { dir: join(homedir(), "Library", "Application Support", "BraveSoftware", "Brave-Browser"), svc: "Brave Safe Storage" },
      ]
    : process.platform === "linux"
      ? [
          { dir: join(homedir(), ".config", "microsoft-edge"), svc: "" },
          { dir: join(homedir(), ".config", "google-chrome"), svc: "" },
          { dir: join(homedir(), ".config", "chromium"), svc: "" },
        ]
      : []

  for (const r of roots) {
    if (!existsSync(r.dir)) continue
    let ls = null
    try { ls = JSON.parse(readFileSync(join(r.dir, "Local State"), "utf8")) } catch {}
    let key = null
    try {
      if (process.platform === "darwin" && r.svc) {
        const pw = await execText("security", ["find-generic-password", "-w", "-s", r.svc], 4000)
        key = pw ? pbkdf2Sync(pw, "saltysalt", 1003, 16, "sha1") : null
      } else if (process.platform === "linux") {
        key = pbkdf2Sync("peanuts", "saltysalt", 1, 16, "sha1")
      } else if (process.platform === "win32") {
        key = await windowsDpapiUnprotect(ls?.os_crypt?.encrypted_key)
      }
    } catch {}
    const profiles = ["Default"]
    try {
      for (const ent of readdirSync(r.dir, { withFileTypes: true })) {
        if (ent.isDirectory() && /^Profile \d+$/i.test(ent.name)) profiles.push(ent.name)
      }
    } catch {}
    for (const p of profiles) {
      const dbFile = [join(r.dir, p, "Network", "Cookies"), join(r.dir, p, "Cookies")].find(existsSync)
      if (!dbFile) continue
      const rows = await copySqliteAndQuery(
        dbFile,
        "SELECT host_key, name, value, encrypted_value FROM cookies WHERE host_key LIKE '%baidu.com%' OR host_key LIKE '%dumate.cn%'",
      )
      if (!rows.length) continue
      const decoded = []
      for (const row of rows) {
        const val = decryptChromiumCookieValue(key, row.encrypted_value, row.host_key, row.value)
        if (val) decoded.push({ name: row.name, value: val, domain: row.host_key })
      }
      const cookies = filterBaiduCookies(decoded)
      if (hasRequiredCookies(cookies)) candidates.push(cookies)
    }
  }
  return candidates
}

// ---- HTML 辅助页面（系统默认浏览器清会话 + 桌面端多账号选择器） ------------

const escapeHtml = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c])

const PAGE_CSS = `
  :root { color-scheme: light dark }
  body { font: 15px/1.6 system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0; padding: 40px 20px; background: #f6f7f9; color: #1c1e21 }
  main { max-width: 720px; margin: 0 auto; background: #fff; border-radius: 14px; padding: 28px 32px; box-shadow: 0 1px 3px rgba(0,0,0,.08) }
  h1 { font-size: 20px; margin: 0 0 10px }
  p { margin: 0 0 14px; color: #4b4f56 }
  .warn { background: #fff4f2; border: 1px solid #ffd6cc; color: #a3321b; padding: 10px 12px; border-radius: 8px; margin-bottom: 16px }
  .ok { background: #f0fdf4; border: 1px solid #bbf7d0; color: #166534; padding: 10px 12px; border-radius: 8px; margin-bottom: 16px }
  .row { display: flex; align-items: center; gap: 10px; padding: 10px 12px; border: 1px solid #e3e5e8; border-radius: 10px; margin-bottom: 8px; cursor: pointer }
  .row:hover { border-color: #b9c0c7; background: #fafbfc }
  .row input { margin: 0; flex: none }
  .row .name { font-weight: 600 }
  .row .badge { font-size: 12px; padding: 2px 6px; border-radius: 6px; background: #e0f2fe; color: #0369a1 }
  .row code { margin-left: auto; color: #6b7280; font-size: 12px }
  .actions { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-top: 18px }
  button, .btn { display: inline-flex; align-items: center; justify-content: center; padding: 10px 18px; border: 0; border-radius: 9px; background: #1c1e21; color: #fff; font: inherit; font-weight: 500; cursor: pointer; text-decoration: none }
  button:hover, .btn:hover { opacity: .9 }
  button:disabled { opacity: .6; cursor: wait }
  .btn-secondary { background: #e8eaed; color: #1c1e21 }
  .hint { margin-top: 18px; font-size: 13px; color: #6b7280 }
  .fallback { display: none; margin-top: 16px; padding: 12px 14px; border-radius: 10px; background: #f8fafc; border: 1px solid #e2e8f0 }
  .fallback.show { display: block }
  @media (prefers-color-scheme: dark) {
    body { background: #111214; color: #eceef2 }
    main { background: #1b1d21; box-shadow: 0 1px 3px rgba(0,0,0,.4) }
    p { color: #b6bcc6 }
    .row { border-color: #2e323a }
    .row:hover { border-color: #4b5260; background: #22252b }
    .row .badge { background: #0c4a6e; color: #bae6fd }
    .row code, .hint { color: #949ba6 }
    button, .btn { background: #eceef2; color: #111214 }
    .btn-secondary { background: #2b2f36; color: #eceef2 }
    .fallback { background: #14161a; border-color: #2e323a }
  }
`

function renderBaiduStartPage({ nonce }) {
  return `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>登录百度搭子新账号</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>${PAGE_CSS}</style></head><body><main>
<h1>登录新的百度账号</h1>
<p>如果默认浏览器里已经登录了上一个百度账号，直接跳转会沿用旧账号会话。建议先清除百度 Passport 会话后再登录新账号（若想省去手动复制，推荐改用 Magpie 中的「浏览器登录（自动获取 Cookie）」方式）。</p>
<div class="actions">
  <button id="go" type="button">清除上一个百度账号登录态并前往登录</button>
  <a class="btn btn-secondary" href="${escapeHtml(LOGIN_URL)}">不清除，直接前往登录</a>
</div>
<p id="status" class="hint"></p>
<div id="fallback" class="fallback">
  <p>浏览器拦截了自动弹出窗口。请依次点击下方链接，再继续登录：</p>
  <ol>
    <li><a href="${escapeHtml(PASSPORT_LOGOUT_URL)}" target="_blank" rel="noopener">退出百度账号当前网页登录态</a></li>
    <li><a href="${escapeHtml(BCE_LOGOUT_URL)}" target="_blank" rel="noopener">清除百度云控制台登录态</a></li>
    <li><a href="${escapeHtml(LOGIN_URL)}">前往百度搭子登录</a></li>
  </ol>
</div>
<script nonce="${escapeHtml(nonce)}">
(() => {
  const btn = document.getElementById("go");
  const status = document.getElementById("status");
  const fallback = document.getElementById("fallback");
  btn.addEventListener("click", () => {
    btn.disabled = true;
    status.textContent = "正在退出上一个百度账号网页登录态…";
    const popup = window.open(${JSON.stringify(PASSPORT_LOGOUT_URL)}, "dumate_logout", "width=520,height=640");
    if (!popup) {
      btn.disabled = false;
      status.textContent = "未能自动打开退出窗口，请使用下方手动步骤。";
      fallback.classList.add("show");
      return;
    }
    setTimeout(() => {
      try { popup.location.href = ${JSON.stringify(BCE_LOGOUT_URL)}; } catch {}
      setTimeout(() => {
        try { popup.close(); } catch {}
        status.textContent = "已清除旧会话，正在前往百度搭子登录页…";
        window.location.replace(${JSON.stringify(LOGIN_URL)});
      }, 1500);
    }, 1000);
  });
})();
</script>
</main></body></html>`
}

function renderDesktopPicker({ profiles, token, error = "" }) {
  const rows = profiles
    .map((p, idx) => {
      const label = p.name || p.accountId || `账号 ${idx + 1}`
      const code = p.uid || p.accountId || p.profileId || `#${idx + 1}`
      const badge = p.active ? `<span class="badge">当前激活</span>` : ""
      return `<label class="row"><input type="radio" name="idx" value="${idx}"${p.active ? " checked" : ""}><span class="name">${escapeHtml(label)}</span>${badge}<code>${escapeHtml(code)}</code></label>`
    })
    .join("")
  return `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>选择百度搭子桌面账号</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>${PAGE_CSS}</style></head><body><main>
<h1>选择要导入的桌面端账号</h1>
<p>检测到百度搭子桌面客户端保存了 ${profiles.length} 个账号，请选择要接入 Magpie 的账号：</p>
${error ? `<div class="warn">${escapeHtml(error)}</div>` : ""}
<form method="POST" action="${PICK_PATH}">
<input type="hidden" name="state" value="${escapeHtml(token)}">
${rows}
<div class="actions"><button type="submit">导入选中账号</button></div>
</form>
</main></body></html>`
}

function renderSimpleNotice(title, body, isOk = true) {
  return `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>${escapeHtml(title)}</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>${PAGE_CSS}</style></head><body><main>
<div class="${isOk ? "ok" : "warn"}">${escapeHtml(title)}</div>
<p>${escapeHtml(body)}</p>
</main></body></html>`
}

// ---- 登录方式实现 ----------------------------------------------------------

async function defaultBrowserSignIn({ switchAccount = false, excludedUids = new Set(), signal: outerSignal, onSuccess, discoverCookies } = {}) {
  let server = null
  let origin = ""
  let state = ""
  let launchUrl = LOGIN_URL
  const closeServer = () => {
    try { server?.close() } catch {}
    try { server?.closeIdleConnections?.() } catch {}
  }

  if (outerSignal?.aborted) {
    return { url: "", instructions: "", method: "code", callback: async () => ({ type: "failed", error: "DuMate 登录已取消" }) }
  }

  if (switchAccount) {
    state = randomBytes(24).toString("base64url")
    server = createServer((req, res) => {
      const reply = (status, text, html = false, nonce = "") => {
        const csp = html
          ? nonce
            ? `default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; form-action 'self'`
            : "default-src 'none'; style-src 'unsafe-inline'"
          : "default-src 'none'"
        res.writeHead(status, {
          "Content-Type": html ? "text/html; charset=utf-8" : "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
          "Referrer-Policy": "no-referrer",
          "Content-Security-Policy": csp,
        })
        res.end(text)
      }
      const u = new URL(req.url || "/", "http://127.0.0.1")
      if (req.headers.host !== origin || u.pathname !== START_PATH || u.searchParams.get("state") !== state) {
        return reply(404, "Not found")
      }
      const nonce = randomBytes(16).toString("base64url")
      return reply(200, renderBaiduStartPage({ nonce }), true, nonce)
    })
    await new Promise((resolve, reject) => {
      server.once("error", reject)
      server.listen(0, "127.0.0.1", resolve)
    })
    origin = `127.0.0.1:${server.address().port}`
    const u = new URL(`http://${origin}${START_PATH}`)
    u.searchParams.set("state", state)
    launchUrl = u.toString()
  }

  const onOuterAbort = () => closeServer()
  outerSignal?.addEventListener?.("abort", onOuterAbort, { once: true })

  return {
    url: launchUrl,
    instructions: switchAccount
      ? "已在系统默认浏览器打开退出旧账号引导页；完成新账号登录后，若使用 Firefox/macOS/Linux 可直接留空提交自动读取 Cookie，或粘贴请求头 Cookie / Cookie-Editor JSON。"
      : "请在打开的默认浏览器中登录 console.bce.baidu.com；如使用 Firefox/macOS/Linux 可留空尝试自动读取 Cookie，Windows Edge/Chrome 建议直接改用第一种「自动获取 Cookie」方式或粘贴 Cookie/JSON。",
    method: "code",
    async callback(input, { signal } = {}) {
      try {
        if (signal?.aborted || outerSignal?.aborted) return { type: "failed", error: "DuMate 登录已取消" }
        const raw = String(input ?? "").trim()
        if (raw) {
          const cookies = parseCookieString(raw)
          if (!hasRequiredCookies(cookies)) {
            return { type: "failed", error: `Cookie 缺少关键字段：${SESSION_COOKIE_HINT}。请复制完整 Cookie 头或 Cookie-Editor JSON` }
          }
          const { info, cookies: verifiedCookies } = await validateConsoleSession(cookies)
          const res = successOf({ cookies: verifiedCookies, info, source: "browser" })
          onSuccess?.(res)
          return res
        }

        const jars = await (discoverCookies ?? discoverLocalBaiduCookies)()
        for (const cookies of jars) {
          try {
            const { info, cookies: verifiedCookies } = await validateConsoleSession(cookies)
            const uid = String(info?.bceAccountId ?? "").trim()
            if (switchAccount && uid && excludedUids.has(uid)) continue
            const res = successOf({ cookies: verifiedCookies, info, source: "browser" })
            onSuccess?.(res)
            return res
          } catch {}
        }
        return {
          type: "failed",
          error: "未能从默认浏览器直接读出有效 Cookie（Windows Chrome/Edge 启用了进程加密保护）。推荐改用「百度账号浏览器登录（自动获取 Cookie）」，或在下方粘贴请求头 Cookie / Cookie-Editor JSON。",
        }
      } catch (e) {
        return { type: "failed", error: `Cookie 验证失败：${e?.message ?? e}` }
      } finally {
        outerSignal?.removeEventListener?.("abort", onOuterAbort)
        closeServer()
      }
    },
  }
}

async function desktopSignIn({ timeoutMs = 5 * 60_000, signal: outerSignal, onSuccess, readProfiles } = {}) {
  const profiles = (readProfiles ?? readDesktopProfiles)()
  if (!profiles.length) {
    return {
      url: "",
      instructions: "直接复用本机百度搭子客户端的登录态（读取 auth.json + .cookie-key，只读，不写任何文件）。",
      method: "auto",
      async callback() {
        return {
          type: "failed",
          error: "未检测到本机百度搭子登录态（qianfan-desktop-app/auth.json）。请先安装并登录百度搭子，或改用自动浏览器登录方式。",
        }
      },
    }
  }

  const finalizeDesktop = async (picked) => {
    let info = null
    let cookies = picked.cookies
    try {
      const checked = await validateConsoleSession(picked.cookies)
      info = checked.info
      cookies = checked.cookies
    } catch {}
    const res = successOf({ cookies, info, desktop: picked, source: "desktop", profileId: picked.profileId })
    onSuccess?.(res)
    return res
  }

  if (profiles.length === 1) {
    return {
      url: "",
      instructions: "直接复用本机百度搭子客户端的登录态（读取 auth.json + .cookie-key，只读，不写任何文件）。",
      method: "auto",
      async callback() {
        return await finalizeDesktop(profiles[0])
      },
    }
  }

  // 多个桌面端账号：通过安全回环选择器让用户点选要导入的一个（默认浏览器打开）
  const state = randomBytes(24).toString("base64url")
  let complete, timer, origin = "", settled = false
  const cleanupAbort = []
  const done = new Promise((resolve) => { complete = resolve })
  const finish = (result) => {
    if (settled) return
    settled = true
    clearTimeout(timer)
    while (cleanupAbort.length) {
      try { cleanupAbort.pop()() } catch {}
    }
    complete(result)
    try { server.close() } catch {}
    try { server.closeIdleConnections?.() } catch {}
  }

  const readBody = (req) => new Promise((resolve) => {
    let size = 0
    const chunks = []
    req.on("data", (c) => {
      size += c.length
      if (size > 16 * 1024) { req.destroy(); resolve(""); return }
      chunks.push(c)
    })
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")))
    req.on("error", () => resolve(""))
  })

  const server = createServer(async (req, res) => {
    const reply = (status, text, html = false) => {
      res.writeHead(status, {
        "Content-Type": html ? "text/html; charset=utf-8" : "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": html ? "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'" : "default-src 'none'",
      })
      res.end(text)
    }
    const u = new URL(req.url || "/", "http://127.0.0.1")
    if (req.headers.host !== origin || u.pathname !== PICK_PATH) return reply(404, "Not found")
    if (req.method === "GET") {
      if (u.searchParams.get("state") !== state) return reply(400, "请求不属于本次导入")
      if (settled) return reply(409, "本次选择已经完成")
      return reply(200, renderDesktopPicker({ profiles, token: state }), true)
    }
    if (req.method === "POST") {
      const form = new URLSearchParams(await readBody(req))
      if (form.get("state") !== state) return reply(400, "表单 state 校验失败")
      if (settled) return reply(409, "本次选择已经完成")
      const idx = Number(form.get("idx"))
      const picked = Number.isInteger(idx) && profiles[idx] ? profiles[idx] : null
      if (!picked) return reply(200, renderDesktopPicker({ profiles, token: state, error: "请选择有效的桌面账号" }), true)
      const result = await finalizeDesktop(picked)
      reply(200, renderSimpleNotice("桌面端账号导入成功", `已导入：${result.accountId}，可关闭此页面返回 Magpie。`, true), true)
      finish(result)
      return
    }
    reply(405, "Method not allowed")
  })

  await new Promise((resolve, reject) => {
    server.once("error", reject)
    server.listen(0, "127.0.0.1", resolve)
  })
  origin = `127.0.0.1:${server.address().port}`
  const pickUrl = `http://${origin}${PICK_PATH}?state=${encodeURIComponent(state)}`
  timer = setTimeout(() => finish({ type: "failed", error: "选择桌面账号超时，请重试" }), timeoutMs)
  timer.unref?.()

  return {
    url: pickUrl,
    instructions: `检测到本机百度搭子共有 ${profiles.length} 个账号，请在浏览器中选择要导入的那一个账号。`,
    method: "auto",
    async callback(_input, { signal } = {}) {
      const bindAbort = (sig) => {
        if (!sig) return
        if (sig.aborted) finish({ type: "failed", error: "DuMate 导入已取消" })
        else if (typeof sig.addEventListener === "function") {
          const h = () => finish({ type: "failed", error: "DuMate 导入已取消" })
          sig.addEventListener("abort", h, { once: true })
          cleanupAbort.push(() => sig.removeEventListener?.("abort", h))
        }
      }
      bindAbort(outerSignal)
      bindAbort(signal)
      return await done
    },
  }
}

function manualCookieSignIn({ onSuccess } = {}) {
  return {
    url: "",
    instructions: `粘贴完整的 Cookie 字符串（name=value; name2=value2 格式）或 Cookie-Editor 导出的 JSON 数组（需包含 ${SESSION_COOKIE_HINT}）：`,
    method: "code",
    async callback(input) {
      const cookies = parseCookieString(input)
      if (!cookies.length || !hasRequiredCookies(cookies)) {
        return {
          type: "failed",
          error: !cookies.length
            ? "无法解析 Cookie（支持请求头 name=value; ... 或 JSON 数组）"
            : `Cookie 缺少关键字段：${SESSION_COOKIE_HINT}`,
        }
      }
      try {
        const { info, cookies: verifiedCookies } = await validateConsoleSession(cookies)
        const res = successOf({ cookies: verifiedCookies, info, source: "manual" })
        onSuccess?.(res)
        return res
      } catch (e) {
        return { type: "failed", error: `Cookie 验证失败：${e?.message ?? e}` }
      }
    },
  }
}

function hasSavedDumateAccount(directory) {
  if (!directory) return false
  try {
    const file = join(directory, "plugin-auth.json")
    if (!existsSync(file)) return false
    const parsed = JSON.parse(readFileSync(file, "utf8"))
    if (!parsed || typeof parsed !== "object") return false
    return Object.keys(parsed).some((k) => k === PROVIDER_ID || k.startsWith(`${PROVIDER_ID}#`))
  } catch {
    return false
  }
}

// ---- Plugin ----------------------------------------------------------------

export const DuMatePlugin = async (input = {}) => {
  const seenAccounts = new Set()
  const seenUids = new Set()
  const rememberAccount = (auth) => {
    const uid = uidOf(auth)
    if (uid) seenUids.add(uid)
    const key = uid || auth?.accountId || auth?.access
    if (key) seenAccounts.add(String(key))
  }
  const hasExistingAccount = () => seenAccounts.size > 0 || hasSavedDumateAccount(input?.directory)

  const consoleCookies = async (auth) => {
    if (auth?.type !== "oauth" || !Array.isArray(auth.cookies) || !auth.cookies.length) throw signInError(auth)
    return auth.cookies
  }
  const signInError = (auth) => {
    const err = new Error(
      auth?.source === "desktop"
        ? "DuMate 桌面端登录态已失效，请打开百度搭子重新登录后在此重新登录"
        : "DuMate 登录态已失效，请重新登录",
    )
    err.signIn = "expired"
    return err
  }

  const cookieHeaderOf = (cookies) => {
    const filtered = buildCookieHeader(cookies, CONSOLE_HOST)
    return filtered || (Array.isArray(cookies) ? cookies : []).map((c) => `${c.name}=${c.value}`).join("; ")
  }

  return {
    config: async (config) => {
      config.provider ??= {}
      const was = config.provider[PROVIDER_ID] ?? {}
      config.provider[PROVIDER_ID] = {
        name: PROVIDER_NAME,
        npm: "@ai-sdk/openai-compatible",
        api: GATEWAY_BASE,
        ...was,
        models: {
          ...Object.fromEntries(
            FALLBACK_MODELS.map((m) => [
              m.id,
              {
                name: m.name,
                limit: { context: m.context, output: m.output },
                tool_call: true,
                reasoning: !!m.reasoning,
                attachment: false,
                modalities: { input: ["text"], output: ["text"] },
              },
            ]),
          ),
          ...loadModels({ stateDir: input.directory }),
          ...(was.models ?? {}),
        },
      }
    },

    provider: {
      id: PROVIDER_ID,
      async models(provider, { auth } = {}) {
        rememberAccount(auth)
        return provider.models
      },
    },

    auth: {
      provider: PROVIDER_ID,
      icon: pluginIcon,

      async refresh(auth) {
        rememberAccount(auth)
        if (auth?.type !== "oauth" || auth.source !== "desktop") return undefined
        const profiles = readDesktopProfiles()
        if (!profiles.length) return undefined
        const matched = profiles.find((p) => matchesDesktopProfile(p, auth))
        // 桌面端切换成另一个账号时，绝不把别的账号 Cookie 写回当前账号
        if (!matched) return undefined
        const oldHeader = cookieHeaderOf(auth.cookies)
        const newHeader = cookieHeaderOf(matched.cookies)
        if (newHeader === oldHeader) return undefined
        const uid = matched.uid || uidOf(auth)
        const name = matched.name || auth.name || ""
        const next = {
          access: "cookie:" + matched.cookies.map((c) => `${c.name}=${c.value}`).join("; "),
          refresh: "",
          expires: 0,
          source: "desktop",
          accountId: name || auth.accountId || uid || PROVIDER_NAME,
          ...(uid ? { uid, bceAccountId: uid } : {}),
          ...(matched.profileId || auth.profileId ? { profileId: matched.profileId || auth.profileId } : {}),
          name,
          cookies: matched.cookies,
        }
        rememberAccount(next)
        return next
      },

      async loader(getAuth) {
        let auth
        try {
          auth = await getAuth()
        } catch (e) {
          return {
            baseURL: GATEWAY_BASE,
            apiKey: "dumate",
            async fetch() {
              return new Response(
                JSON.stringify({ error: { message: `DuMate 登录态读取失败: ${e?.message ?? e}`, type: "api_error" } }),
                { status: 502, headers: { "Content-Type": "application/json", "X-Magpie-Sign-In": "kept" } },
              )
            },
          }
        }
        rememberAccount(auth)
        if (auth?.type !== "oauth" || !Array.isArray(auth.cookies) || !auth.cookies.length) {
          return {
            baseURL: GATEWAY_BASE,
            apiKey: "dumate",
            async fetch() {
              return new Response(
                JSON.stringify({ error: { message: "DuMate 未登录，请先在 Magpie 登录", type: "authentication_error" } }),
                { status: 401, headers: { "Content-Type": "application/json", "X-Magpie-Sign-In": "expired" } },
              )
            },
          }
        }
        const cookies = auth.cookies
        return {
          baseURL: GATEWAY_BASE,
          apiKey: "dumate",
          async fetch(input, init = {}) {
            const req = input instanceof Request ? input : null
            let target
            try { target = new URL(req ? req.url : String(input)) } catch {}
            const gateway = new URL(GATEWAY_BASE)
            if (!target || target.origin !== gateway.origin || target.pathname !== gateway.pathname + "/chat/completions" || target.username || target.password) {
              return new Response(JSON.stringify({ error: { message: "DuMate only accepts its official chat endpoint", type: "invalid_request_error" } }), { status: 400, headers: { "Content-Type": "application/json" } })
            }
            let bodyText = init?.body
            if (bodyText === undefined && req) bodyText = await req.clone().text()
            bodyText = normalizeReasoningBody(bodyText)
            const ckHeader = cookieHeaderOf(cookies)
            let cred
            try {
              cred = await fetchGatewayToken(ckHeader)
            } catch (e) {
              const expired = e?.signIn === "expired"
              return new Response(
                JSON.stringify({ error: { message: e?.message ?? String(e), type: expired ? "authentication_error" : "api_error" } }),
                { status: expired ? 401 : 502, headers: { "Content-Type": "application/json", "X-Magpie-Sign-In": expired ? "expired" : "kept" } },
              )
            }
            const headers = new Headers(init?.headers ?? req?.headers)
            headers.set("Authorization", `Bearer ${cred.token}`)
            headers.set("Content-Type", "application/json")
            headers.delete("x-api-key")
            headers.delete("content-length")
            const res = await fetch(req ? req.url : input, {
              ...init,
              method: init?.method ?? req?.method ?? "POST",
              headers,
              body: bodyText,
              redirect: "error",
            })
            if (res.status === 401) {
              tokenCache.delete(ckHeader)
              return new Response(
                JSON.stringify({ error: { message: "DuMate gateway token 已失效并清除缓存，请重试或重新登录", type: "authentication_error" } }),
                { status: 401, headers: { "Content-Type": "application/json", "X-Magpie-Sign-In": "expired" } },
              )
            }
            return res
          },
        }
      },

      async usage(getAuth) {
        let auth
        try {
          auth = await getAuth()
        } catch (e) {
          return { error: cardText(e?.message) || "登录态读取失败", signIn: e?.signIn === "expired" ? "expired" : "kept" }
        }
        rememberAccount(auth)
        if (auth?.type !== "oauth" || !Array.isArray(auth.cookies) || !auth.cookies.length) {
          return { error: "没有登录信息，请先在 Magpie 登录", signIn: "kept" }
        }
        try {
          const cookies = await consoleCookies(auth)
          const header = cookieHeaderOf(cookies)
          let overviewError = null
          const [overview, info] = await Promise.all([
            consoleGet(
              "/api/dumate/points/quota_overview?timezone=Asia%2FShanghai&clientType=desktop&ignoreLoginBonus=true",
              header,
            ).catch((e) => {
              overviewError = e
              return null
            }),
            consoleGet("/api/dumate/points/loginBonusInfo", header).catch(() => null),
          ])
          if (!overview) throw overviewError ?? new Error("quota_overview 不可用")
          const total = parseFloat(overview.totalPoints) || 0
          const used = parseFloat(overview.usedPoints) || 0
          const packs = [...(overview.subscription ?? []), ...(overview.incremental ?? [])]
          let soonest = null
          for (const p of packs) {
            if (p?.status !== "active") continue
            const expMs = p.expireDate == null ? NaN : Number(p.expireDate) * 1000
            if (!Number.isFinite(expMs) || expMs <= 0) continue
            if (!soonest || expMs < soonest.ms) soonest = { ms: expMs, points: parseFloat(p.totalPoints) || 0 }
          }
          return {
            plan: info && info.totalTimes ? `已签到 ${info.totalTimes} 天` : "Free",
            balance: `${(total - used).toFixed(2)} 积分`,
            windows: [
              {
                name: "Points",
                used: total > 0 ? (100 * used) / total : 0,
                display: `${used.toFixed(2)} / ${total.toFixed(2)}`,
                amount: used,
                limit: total,
                unit: "points",
                ...(soonest
                  ? { runsOutAt: new Date(soonest.ms).toISOString(), runsOut: Math.min(total - used, soonest.points) }
                  : {}),
              },
            ],
            user: auth.name || auth.accountId || PROVIDER_NAME,
            signIn: "kept",
          }
        } catch (e) {
          return { error: cardText(e?.message) || "用量查询失败", signIn: e?.signIn === "expired" ? "expired" : "kept" }
        }
      },

      async checkin(getAuth) {
        let auth
        try {
          auth = await getAuth()
        } catch (e) {
          return {
            outcome: "failed",
            message: cardText(e?.message) || "登录态读取失败",
            ...(e?.signIn === "expired" ? { signIn: "expired" } : {}),
          }
        }
        rememberAccount(auth)
        if (auth?.type !== "oauth" || !Array.isArray(auth.cookies) || !auth.cookies.length) {
          return { outcome: "failed", message: "没有登录信息，请先在 Magpie 登录" }
        }
        const deadline = Date.now() + CHECKIN_BUDGET_MS
        try {
          const cookies = await consoleCookies(auth)
          const header = cookieHeaderOf(cookies)
          let before = null
          try {
            before = await consoleGet("/api/dumate/points/loginBonusInfo", header)
          } catch (e) {
            if (e?.signIn === "expired") throw e
          }
          if (before?.hasIssued === true) {
            return {
              outcome: "done",
              message: `今日已签到（累计 ${cardText(before.totalTimes) || "?"} 天）`,
            }
          }
          if (Date.now() >= deadline) {
            return { outcome: "failed", message: "签到超时，稍后自动重试" }
          }
          const beforePoints = parseFloat(before?.totalPoints ?? "0") || 0
          await consolePost("/api/dumate/points/loginBonus", {}, cookies)
          let after = null
          try {
            after = await consoleGet("/api/dumate/points/loginBonusInfo", header)
          } catch {}
          if (after?.hasIssued === true) {
            const delta = Math.max(0, Math.round((parseFloat(after.totalPoints ?? "0") || 0) - beforePoints))
            return {
              outcome: "claimed",
              ...(delta ? { credit: delta } : {}),
              message: `签到成功${delta ? ` +${delta} 积分` : ""}（累计 ${cardText(after.totalTimes) || "?"} 天）`,
            }
          }
          return { outcome: "inactive", message: "签到请求已提交，但今日积分尚未到账（可能延迟，稍后自动重试）" }
        } catch (e) {
          return {
            outcome: "failed",
            message: cardText(e?.message) || "签到失败",
            ...(e?.signIn === "expired" ? { signIn: "expired" } : {}),
          }
        }
      },

      methods: [
        {
          type: "oauth",
          label: "百度账号浏览器登录（自动获取 Cookie，隔离窗口不串号）",
          authorize: async (_inputs, { signal } = {}) =>
            browserAutoSignIn({ signal, onSuccess: rememberAccount }),
        },
        {
          type: "oauth",
          label: "百度账号（系统默认浏览器 / 切换第二个账号先清旧会话）",
          authorize: async (_inputs, { signal } = {}) =>
            defaultBrowserSignIn({
              switchAccount: hasExistingAccount(),
              excludedUids: seenUids,
              signal,
              onSuccess: rememberAccount,
            }),
        },
        {
          type: "oauth",
          label: "百度搭子桌面端登录态（自动识别多账号 / 只读 auth.json）",
          authorize: async (_inputs, { signal } = {}) => desktopSignIn({ signal, onSuccess: rememberAccount }),
        },
        {
          type: "oauth",
          label: "手动粘贴 Cookie / JSON 字符串",
          authorize: async () => manualCookieSignIn({ onSuccess: rememberAccount }),
        },
      ],
    },
  }
}

export default DuMatePlugin

export const _internal = {
  parseCookieString,
  filterBaiduCookies,
  hasRequiredCookies,
  buildCookieHeader,
  extractCsrfToken,
  readDesktopLogin,
  readDesktopProfiles,
  matchesDesktopProfile,
  desktopUserDataDir,
  iconFromPluginDir,
  iconFromDesktopApp,
  iconFromBundle,
  successOf,
  uidOf,
  browserAutoSignIn,
  defaultBrowserSignIn,
  desktopSignIn,
  manualCookieSignIn,
  hasSavedDumateAccount,
  decryptChromiumCookieValue,
}
