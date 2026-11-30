import test from "node:test"
import assert from "node:assert/strict"
import { createCipheriv, createHash, randomBytes } from "node:crypto"
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { DuMatePlugin, _internal } from "../index.mjs"
import { loadModels } from "../models.mjs"

const {
  parseCookieString,
  filterBaiduCookies,
  hasRequiredCookies,
  readDesktopProfiles,
  matchesDesktopProfile,
  browserAutoSignIn,
  defaultBrowserSignIn,
  desktopSignIn,
  manualCookieSignIn,
  hasSavedDumateAccount,
  decryptChromiumCookieValue,
} = _internal

function encryptCookies(cookies, key) {
  const iv = randomBytes(12)
  const cipher = createCipheriv("aes-256-gcm", key, iv)
  const ct = Buffer.concat([cipher.update(JSON.stringify(cookies), "utf8"), cipher.final()])
  return Buffer.concat([iv, cipher.getAuthTag(), ct]).toString("base64")
}

async function withMockFetch(routes, fn) {
  const orig = globalThis.fetch
  const realFetch = orig
  globalThis.fetch = async (input, init = {}) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input?.url ?? ""
    if (url.startsWith("http://127.0.0.1:")) return await realFetch(input, init)
    for (const [match, reply] of routes) {
      if (typeof match === "string" ? url.includes(match) : match.test(url)) {
        return typeof reply === "function" ? await reply(url, init) : reply
      }
    }
    return new Response("unexpected route: " + url, { status: 599 })
  }
  try {
    return await fn(realFetch)
  } finally {
    globalThis.fetch = orig
  }
}

test("config & opencode 入口：显示名为 百度搭子Dumate，main/exports 符合宿主契约", async () => {
  const hooks = await DuMatePlugin({})
  const cfg = {}
  await hooks.config(cfg)
  assert.equal(cfg.provider.dumate.name, "百度搭子Dumate")
  assert.equal(hooks.auth.methods.length, 4)

  const v1 = await import("../opencode.mjs")
  for (const [k, v] of Object.entries(v1)) {
    assert.equal(typeof v, "function", `opencode.mjs 只能导出函数，发现 ${k}`)
  }
  const v2 = (await import("../opencode2.mjs")).default
  assert.equal(v2.id, "magpie-dumate-auth")
  assert.equal(typeof v2.setup, "function")
})

test("browserAutoSignIn：隔离窗口轮询 CDP 自动获取 httpOnly Cookie + uid 并销毁临时窗口", async () => {
  let polls = 0
  let closed = false
  const session = await browserAutoSignIn({
    pollIntervalMs: 10,
    launchBrowser: async (url) => {
      assert.match(url, /^https:\/\/login\.bce\.baidu\.com\//)
      return {
        isClosed: () => false,
        async readCookies() {
          polls++
          if (polls === 1) {
            return [{ name: "BDUSS", value: "bd-1", domain: ".baidu.com" }]
          }
          if (polls === 2) {
            return [
              { name: "BDUSS", value: "bd-1", domain: ".baidu.com" },
              { name: "bce-sessionid", value: "sess-auto", domain: ".baidu.com" },
            ]
          }
          return [
            { name: "BDUSS", value: "bd-1", domain: ".baidu.com" },
            { name: "bce-sessionid", value: "sess-auto", domain: ".baidu.com" },
            { name: "bce-user-info", value: "uid%7Ccsrf-auto", domain: "console.bce.baidu.com" },
            { name: "unrelated", value: "skip", domain: "example.com" },
          ]
        },
        async close() {
          closed = true
        },
      }
    },
  })
  assert.equal(session.opened, true)

  await withMockFetch([
    [/\/api\/dumate\/user\/info/, (_url, init) => {
      assert.match(init.headers.Cookie, /bce-sessionid=sess-auto/)
      assert.ok(!init.headers.Cookie.includes("unrelated="))
      return Response.json({
        code: 0,
        success: true,
        result: { bceAccountId: "bce-uid-001", displayName: "一号搭子" },
      })
    }],
  ], async () => {
    const res = await session.callback()
    assert.equal(res.type, "success")
    assert.equal(res.uid, "bce-uid-001")
    assert.equal(res.bceAccountId, "bce-uid-001")
    assert.equal(res.accountId, "一号搭子")
    assert.equal(res.source, "browser")
    assert.ok(res.cookies.some((c) => c.name === "bce-user-info"))
    assert.equal(closed, true)
  })
})

test("browserAutoSignIn：用户关闭窗口或 AbortSignal 取消时立即清理并结束", async () => {
  let closedA = false
  const sClosed = await browserAutoSignIn({
    pollIntervalMs: 10,
    launchBrowser: async () => ({
      isClosed: () => true,
      readCookies: async () => [],
      close: async () => { closedA = true },
    }),
  })
  const rClosed = await sClosed.callback()
  assert.equal(rClosed.type, "failed")
  assert.match(rClosed.error, /已关闭/)
  assert.equal(closedA, true)

  const ac = new AbortController()
  let closedB = false
  const sAbort = await browserAutoSignIn({
    pollIntervalMs: 50,
    signal: ac.signal,
    launchBrowser: async () => ({
      isClosed: () => false,
      readCookies: async () => [],
      close: async () => { closedB = true },
    }),
  })
  setTimeout(() => ac.abort(), 30)
  const rAbort = await sAbort.callback()
  assert.equal(rAbort.type, "failed")
  assert.match(rAbort.error, /已取消/)
  assert.equal(closedB, true)
})

test("defaultBrowserSignIn & DuMatePlugin：已有账号时默认浏览器方式打开 /oauth/start 清会话并支持 JSON Cookie 与 uid 去重", async () => {
  const dir = mkdtempSync(join(tmpdir(), "dumate-plugin-dir-"))
  try {
    writeFileSync(join(dir, "plugin-auth.json"), JSON.stringify({ dumate: { type: "oauth" } }))
    assert.equal(hasSavedDumateAccount(dir), true)

    const hooks = await DuMatePlugin({ directory: dir })
    const m = await hooks.auth.methods[1].authorize()
    const u = new URL(m.url)
    assert.equal(u.pathname, "/oauth/start")

    const pageRes = await fetch(m.url)
    assert.equal(pageRes.status, 200)
    const html = await pageRes.text()
    assert.match(html, /passport\.baidu\.com\/\?logout/)
    assert.match(html, /login\.bce\.baidu\.com\/logout/)

    // 验证提交 Cookie-Editor JSON 数组格式
    await withMockFetch([
      [/\/api\/dumate\/user\/info/, () => Response.json({
        code: 0,
        success: true,
        result: { bceAccountId: "bce-uid-002", displayName: "二号搭子" },
      })],
    ], async () => {
      const jsonInput = JSON.stringify([
        { name: "bce-sessionid", value: "s-2", domain: ".baidu.com" },
        { name: "bce-user-info", value: "u2", domain: "console.bce.baidu.com" },
        { name: "expired", value: "old", domain: ".baidu.com", expirationDate: 1 },
      ])
      const res = await m.callback(jsonInput)
      assert.equal(res.type, "success")
      assert.equal(res.uid, "bce-uid-002")
      assert.equal(res.accountId, "二号搭子")
      assert.ok(!res.cookies.some((c) => c.name === "expired"))
    })
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }

  // 切换模式自动发现本地浏览器 Cookie 时会跳过 seenUids 里的旧账号
  const excluded = new Set(["uid-1"])
  const switchSession = await defaultBrowserSignIn({
    switchAccount: true,
    excludedUids: excluded,
    discoverCookies: async () => [
      [{ name: "bce-sessionid", value: "ck-1", domain: ".baidu.com" }],
      [{ name: "bce-sessionid", value: "ck-2", domain: ".baidu.com" }],
    ],
  })
  await withMockFetch([
    [/\/api\/dumate\/user\/info/, (_url, init) => {
      if (init.headers.Cookie.includes("ck-1")) {
        return Response.json({ code: 0, success: true, result: { bceAccountId: "uid-1", displayName: "旧号" } })
      }
      return Response.json({ code: 0, success: true, result: { bceAccountId: "uid-2", displayName: "新号" } })
    }],
  ], async () => {
    const picked = await switchSession.callback("")
    assert.equal(picked.type, "success")
    assert.equal(picked.uid, "uid-2")
    assert.equal(picked.accountId, "新号")
  })
})

test("readDesktopProfiles & desktopSignIn & refresh：桌面多账号逐个导入且 refresh 绝不串号覆盖", async () => {
  const dir = mkdtempSync(join(tmpdir(), "dumate-multi-desk-"))
  const prevEnv = process.env.DUMATE_USER_DATA_DIR
  process.env.DUMATE_USER_DATA_DIR = dir
  try {
    const key = randomBytes(32)
    const c1 = [{ name: "bce-sessionid", value: "sess-A", domain: ".baidu.com" }]
    const c2 = [{ name: "bce-sessionid", value: "sess-B", domain: ".baidu.com" }]
    writeFileSync(join(dir, ".cookie-key"), key)
    writeFileSync(join(dir, "auth.json"), JSON.stringify({
      activeProviderType: "bce",
      activeProfileId: "prof-b",
      cookies: encryptCookies(c2, key),
      accountProfiles: [
        { profileId: "prof-a", loginType: "bce", bceAccountId: "uid-a", displayName: "甲", encryptedCookies: encryptCookies(c1, key) },
        { profileId: "prof-b", loginType: "bce", bceAccountId: "uid-b", displayName: "乙", encryptedCookies: encryptCookies(c2, key) },
      ],
    }))

    const list = readDesktopProfiles()
    assert.equal(list.length, 2)
    assert.equal(list[0].uid, "uid-a")
    assert.equal(list[1].active, true)

    // 多账号桌面导入弹出选择器，选 idx=0 导入甲
    const deskSession = await desktopSignIn()
    const u = new URL(deskSession.url)
    assert.equal(u.pathname, "/desktop/pick")
    const formPage = await (await fetch(deskSession.url)).text()
    assert.match(formPage, /甲/)
    assert.match(formPage, /乙/)

    await withMockFetch([
      [/\/api\/dumate\/user\/info/, () => Response.json({ code: 0, success: true, result: { bceAccountId: "uid-a", displayName: "甲" } })],
    ], async () => {
      const state = u.searchParams.get("state")
      const postRes = await fetch(`http://${u.host}/desktop/pick`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ state, idx: "0" }).toString(),
      })
      assert.equal(postRes.status, 200)
      const picked = await deskSession.callback()
      assert.equal(picked.type, "success")
      assert.equal(picked.uid, "uid-a")
      assert.equal(picked.profileId, "prof-a")
      assert.equal(picked.accountId, "甲")
    })

    // refresh：模拟桌面端当前激活的是 prof-b，且 prof-a Cookie 更新了，refresh 只能匹配各自 uid
    const hooks = await DuMatePlugin({})
    const c1New = [{ name: "bce-sessionid", value: "sess-A2", domain: ".baidu.com" }]
    writeFileSync(join(dir, "auth.json"), JSON.stringify({
      activeProviderType: "bce",
      activeProfileId: "prof-b",
      cookies: encryptCookies(c2, key),
      accountProfiles: [
        { profileId: "prof-a", loginType: "bce", bceAccountId: "uid-a", displayName: "甲", encryptedCookies: encryptCookies(c1New, key) },
        { profileId: "prof-b", loginType: "bce", bceAccountId: "uid-b", displayName: "乙", encryptedCookies: encryptCookies(c2, key) },
      ],
    }))
    const refreshedA = await hooks.auth.refresh({
      type: "oauth", source: "desktop", uid: "uid-a", profileId: "prof-a", accountId: "甲", cookies: c1,
    })
    assert.equal(refreshedA.uid, "uid-a")
    assert.equal(refreshedA.cookies[0].value, "sess-A2")

    // 若 auth.json 里只剩 prof-b，refresh 甲必须返回 undefined，绝不能把乙写成甲
    writeFileSync(join(dir, "auth.json"), JSON.stringify({
      activeProviderType: "bce",
      activeProfileId: "prof-b",
      cookies: encryptCookies(c2, key),
      accountProfiles: [
        { profileId: "prof-b", loginType: "bce", bceAccountId: "uid-b", displayName: "乙", encryptedCookies: encryptCookies(c2, key) },
      ],
    }))
    const mismatch = await hooks.auth.refresh({
      type: "oauth", source: "desktop", uid: "uid-a", profileId: "prof-a", accountId: "甲", cookies: c1New,
    })
    assert.equal(mismatch, undefined)
  } finally {
    if (prevEnv === undefined) delete process.env.DUMATE_USER_DATA_DIR
    else process.env.DUMATE_USER_DATA_DIR = prevEnv
    rmSync(dir, { recursive: true, force: true })
  }
})

test("manualCookieSignIn & models.mjs & decryptChromiumCookieValue：支持 Cookie: 前缀、遗留目录回退、跳过 v20", async () => {
  await withMockFetch([
    [/\/api\/dumate\/user\/info/, () => Response.json({ code: 0, success: true, result: { bceAccountId: "u-m", displayName: "手填号" } })],
  ], async () => {
    const m = await manualCookieSignIn()
    const ok = await m.callback("Cookie: bce-sessionid=s-m; bce-user-info=u")
    assert.equal(ok.type, "success")
    assert.equal(ok.uid, "u-m")
    assert.equal(ok.accountId, "手填号")
  })

  // legacy dumate-rance snapshot fallback
  const stateDir = mkdtempSync(join(tmpdir(), "dumate-snap-"))
  try {
    const legacyDir = join(stateDir, "dumate-rance")
    mkdirSync(legacyDir, { recursive: true })
    writeFileSync(join(legacyDir, "models.snapshot.json"), JSON.stringify({
      schema: 1,
      models: {
        "legacy-chat": { id: "legacy-chat", limit: { context: 128000, output: 16384 }, modalities: { input: ["text"] } },
      },
    }))
    const loaded = loadModels({ stateDir, userDataDir: join(stateDir, "none") })
    assert.ok(loaded["legacy-chat"])
  } finally {
    rmSync(stateDir, { recursive: true, force: true })
  }

  // parseCookieString 与 Chromium v10/v20 解密
  assert.equal(parseCookieString('Cookie: bce-sessionid="s1"; BDUSS=b1').length, 2)
  assert.equal(filterBaiduCookies([{ name: "x", value: "1", domain: ".baidu.com" }, { name: "y", value: "2", domain: "evil.com" }]).length, 1)
  const host = ".baidu.com"
  const mk = randomBytes(32)
  const iv = randomBytes(12)
  const plain = Buffer.concat([createHash("sha256").update(host).digest(), Buffer.from("ok", "utf8")])
  const c = createCipheriv("aes-256-gcm", mk, iv)
  const enc = Buffer.concat([c.update(plain), c.final()])
  const v10 = Buffer.concat([Buffer.from("v10"), iv, enc, c.getAuthTag()])
  assert.equal(decryptChromiumCookieValue(mk, v10, host, "", "win32"), "ok")
  assert.equal(decryptChromiumCookieValue(mk, Buffer.from("v20xxxx"), host, "", "win32"), "")
  assert.equal(matchesDesktopProfile({ profileId: "p1", uid: "u1" }, { profileId: "p1", uid: "u1" }), true)
  assert.equal(matchesDesktopProfile({ profileId: "p2", uid: "u2" }, { profileId: "p1", uid: "u1" }), false)
})

test("browserAutoSignIn & manualCookieSignIn：支持 bce-long-term-sessionid、非阻塞 authorize、302/瞬态失败可重试且合入 Set-Cookie", async () => {
  assert.equal(hasRequiredCookies([{ name: "bce-long-term-sessionid", value: "lt-1", domain: ".bce.baidu.com" }]), true)
  assert.equal(hasRequiredCookies([{ name: "BDUSS", value: "bd-1", domain: ".baidu.com" }]), false)

  // authorize() 不能阻塞等待浏览器冷启动；同时 launchBrowser 仍收到登录 URL
  let launchResolved = false
  let launchedUrl = ""
  let closed = false
  const session = await browserAutoSignIn({
    pollIntervalMs: 10,
    probeRetryMs: 25,
    launchBrowser: async (url) => {
      launchedUrl = url
      await new Promise((r) => setTimeout(r, 80))
      launchResolved = true
      return {
        isClosed: () => false,
        readCookies: async () => [
          { name: "BDUSS", value: "bd-lt", domain: ".baidu.com" },
          { name: "bce-long-term-sessionid", value: "lt-sess-99", domain: ".bce.baidu.com" },
          { name: "bce-user-info", value: "u99", domain: ".bce.baidu.com" },
        ],
        close: async () => { closed = true },
      }
    },
  })
  assert.equal(launchResolved, false, "authorize() 应立即返回而不是同步卡等浏览器就绪")
  assert.equal(session.opened, true)
  assert.equal(session.url, "")
  assert.match(launchedUrl, /^https:\/\/login\.bce\.baidu\.com\/\?from=oa_dumate&redirect=/)

  // 第一次 /api/dumate/user/info 返回 302（模拟刚回跳会话未就绪），随后重试必须再次探测同一组 Cookie 并成功
  let userInfoCalls = 0
  await withMockFetch([
    [/\/api\/dumate\/user\/info/, (_url, init) => {
      userInfoCalls++
      assert.match(init.headers.Cookie, /bce-long-term-sessionid=lt-sess-99/)
      if (userInfoCalls === 1) {
        return new Response("", { status: 302, headers: { Location: "https://login.bce.baidu.com" } })
      }
      const headers = new Headers({ "Content-Type": "application/json" })
      headers.append("Set-Cookie", "bce-sessionid=issued-short; Domain=.bce.baidu.com; Path=/; HttpOnly")
      return new Response(JSON.stringify({
        code: 0,
        success: true,
        result: { bceAccountId: "bce-lt-99", displayName: "长效搭子" },
      }), { status: 200, headers })
    }],
  ], async () => {
    const res = await session.callback()
    assert.equal(userInfoCalls, 2)
    assert.equal(res.type, "success")
    assert.equal(res.uid, "bce-lt-99")
    assert.equal(res.accountId, "长效搭子")
    assert.ok(res.cookies.some((c) => c.name === "bce-long-term-sessionid" && c.value === "lt-sess-99"))
    assert.ok(res.cookies.some((c) => c.name === "bce-sessionid" && c.value === "issued-short"))
    assert.equal(closed, true)
  })

  // 验证手填 Cookie 也同样放行 bce-long-term-sessionid
  await withMockFetch([
    [/\/api\/dumate\/user\/info/, () => Response.json({
      code: 0,
      success: true,
      result: { bceAccountId: "bce-lt-manual", displayName: "手填长效" },
    })],
  ], async () => {
    const m = await manualCookieSignIn()
    const ok = await m.callback("Cookie: bce-long-term-sessionid=lt-m; bce-user-info=um")
    assert.equal(ok.type, "success")
    assert.equal(ok.uid, "bce-lt-manual")
  })
})
