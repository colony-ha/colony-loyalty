const SESSION_TTL_SECONDS = 60 * 60 * 24 * 30;
const PBKDF2_ITERATIONS = 100000;
const encoder = new TextEncoder();

function json(data, status = 200, origin = "*") {
  return Response.json(data, { status, headers: {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Vary": "Origin", "Cache-Control": "no-store"
  }});
}
function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function fromBase64url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}
async function sha256(value) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(value)));
}
async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS }, key, 256);
  return `pbkdf2-sha256$${PBKDF2_ITERATIONS}$${base64url(salt)}$${base64url(new Uint8Array(bits))}`;
}
async function verifyPassword(password, stored) {
  try {
    const [algorithm, iterationsText, saltText, expectedText] = stored.split("$");
    if (algorithm !== "pbkdf2-sha256") return false;
    const iterations = Number(iterationsText);
    if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 1000000) return false;
    const salt = fromBase64url(saltText), expected = fromBase64url(expectedText);
    const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
    const actual = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256));
    if (actual.length !== expected.length) return false;
    let difference = 0;
    for (let i = 0; i < actual.length; i++) difference |= actual[i] ^ expected[i];
    return difference === 0;
  } catch { return false; }
}
function normalizeIdentity(value) { return String(value ?? "").trim().toLowerCase(); }
function validEmail(value) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value) && value.length <= 254; }
function validUsername(value) { return /^[a-z0-9._-]{3,30}$/.test(value); }
function validPhone(value) { return /^\+?[0-9]{7,20}$/.test(value); }
async function readJson(request) { try { return await request.json(); } catch { return null; } }
async function createSession(env, merchantId) {
  const token = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const tokenHash = base64url(await sha256(token));
  const expiresAt = Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS;
  await env.DB.prepare("INSERT INTO auth_sessions (id, merchant_id, token_hash, expires_at) VALUES (?, ?, ?, ?)")
    .bind(crypto.randomUUID(), merchantId, tokenHash, expiresAt).run();
  return { token, expiresAt };
}
async function getAuthenticatedMerchant(request, env) {
  const match = (request.headers.get("Authorization") || "").match(/^Bearer\s+([A-Za-z0-9_-]{30,})$/i);
  if (!match) return null;
  const tokenHash = base64url(await sha256(match[1]));
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare(`SELECT m.id, m.email, m.username, m.phone, m.status, m.created_at,
    s.id AS session_id, s.expires_at FROM auth_sessions s
    JOIN merchants m ON m.id = s.merchant_id WHERE s.token_hash = ? AND s.expires_at > ? LIMIT 1`)
    .bind(tokenHash, now).first();
  if (!row || row.status === "suspended") return null;
  return { merchant: row, tokenHash };
}
async function handleRegister(request, env) {
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid JSON body" }, 400);
  const email = normalizeIdentity(body.email), username = normalizeIdentity(body.username);
  const phone = String(body.phone ?? "").trim().replace(/[\s()-]/g, "");
  const password = String(body.password ?? "");
  if (!validEmail(email)) return json({ error: "Invalid email address" }, 400);
  if (!validUsername(username)) return json({ error: "Username must be 3-30 characters: letters, numbers, dot, underscore or hyphen" }, 400);
  if (!validPhone(phone)) return json({ error: "Invalid phone number" }, 400);
  if (password.length < 8 || password.length > 128) return json({ error: "Password must be between 8 and 128 characters" }, 400);
  const id = crypto.randomUUID(), storeId = crypto.randomUUID(), passwordHash = await hashPassword(password);
  let storeSlug = username;
  const slugExists = await env.DB.prepare("SELECT id FROM stores WHERE slug = ? LIMIT 1").bind(storeSlug).first();
  if (slugExists) storeSlug = `${username}-${crypto.randomUUID().slice(0, 8)}`;
  try {
    await env.DB.batch([
      env.DB.prepare(`INSERT INTO merchants (id, email, username, phone, password_hash, status)
        VALUES (?, ?, ?, ?, ?, 'pending')`).bind(id, email, username, phone, passwordHash),
      env.DB.prepare("INSERT INTO stores (id, merchant_id, name, slug) VALUES (?, ?, ?, ?)")
        .bind(storeId, id, username, storeSlug)
    ]);
  } catch (error) {
    const message = String(error?.message || "");
    if (/UNIQUE constraint failed/i.test(message))
      return json({ error: "Email, username, phone or store address is already registered" }, 409);
    throw error;
  }
  try {
    const session = await createSession(env, id);
    return json({ message: "Account and store created. Your account is awaiting activation.", token: session.token,
      expires_at: session.expiresAt, merchant: { id, email, username, phone, status: "pending" },
      store: { id: storeId, name: username, slug: storeSlug } }, 201);
  } catch { return json({ error: "Account and store created, but session creation failed. Please sign in." }, 500); }
}
async function handleLogin(request, env) {
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid JSON body" }, 400);
  const identity = normalizeIdentity(body.identity), password = String(body.password ?? "");
  if (!identity || !password || password.length > 128) return json({ error: "Invalid login credentials" }, 400);
  const merchant = await env.DB.prepare(`SELECT id, email, username, phone, password_hash, status, created_at
    FROM merchants WHERE email = ? OR username = ? OR phone = ? LIMIT 1`).bind(identity, identity, identity).first();
  if (!merchant || !(await verifyPassword(password, merchant.password_hash))) return json({ error: "Incorrect login credentials" }, 401);
  if (merchant.status === "suspended") return json({ error: "This account is suspended. Contact the platform administrator." }, 403);
  const session = await createSession(env, merchant.id);
  return json({ message: "Signed in successfully", token: session.token, expires_at: session.expiresAt,
    merchant: { id: merchant.id, email: merchant.email, username: merchant.username, phone: merchant.phone,
      status: merchant.status, created_at: merchant.created_at } });
}

async function requireActiveMerchant(request, env) {
  const auth = await getAuthenticatedMerchant(request, env);
  if (!auth) return { error: json({ error: "Unauthenticated" }, 401) };
  if (auth.merchant.status !== "active") return { error: json({ error: "Account is not active" }, 403) };
  const sub = await env.DB.prepare("SELECT plan, expires_at, status FROM subscriptions WHERE merchant_id = ? ORDER BY created_at DESC LIMIT 1")
    .bind(auth.merchant.id).first();
  const now = Math.floor(Date.now() / 1000);
  if (!sub || sub.status !== "active" || (sub.expires_at && Number(sub.expires_at) <= now)) {
    return { error: json({ error: "An active subscription is required" }, 403) };
  }
  return { auth, subscription: sub };
}
async function handleCustomers(request, env) {
  const access = await requireActiveMerchant(request, env);
  if (access.error) return access.error;
  const merchantId = access.auth.merchant.id;
  const store = await env.DB.prepare("SELECT id FROM stores WHERE merchant_id = ? LIMIT 1").bind(merchantId).first();
  if (!store) return json({ error: "لم يتم إنشاء متجر لهذا الحساب بعد" }, 404);
  const storeId = store.id;
  const url = new URL(request.url);
  if (request.method === "GET") {
    const q = String(url.searchParams.get("q") || "").trim().slice(0, 100);
    const pattern = "%" + q + "%";
    const result = await env.DB.prepare(`SELECT id, name, phone, membership_code, points_balance, status, created_at
      FROM customers WHERE store_id = ? AND (? = '' OR name LIKE ? OR phone LIKE ? OR membership_code LIKE ?)
      ORDER BY created_at DESC LIMIT 200`).bind(storeId, q, pattern, pattern, pattern).all();
    return json({ customers: result.results || [] });
  }
  if (request.method === "POST") {
    const body = await readJson(request);
    if (!body) return json({ error: "Invalid JSON" }, 400);
    const name = String(body.name || "").trim().replace(/\s+/g, " ");
    const phone = String(body.phone || "").trim().replace(/[\s()-]/g, "");
    if (name.length < 2 || name.length > 100) return json({ error: "اسم الزبون يجب أن يكون بين حرفين و100 حرف" }, 400);
    if (!validPhone(phone)) return json({ error: "رقم الهاتف غير صالح" }, 400);
    for (let attempt = 0; attempt < 30; attempt++) {
      const membership = String(crypto.getRandomValues(new Uint16Array(1))[0] % 10000).padStart(4, "0");
      try {
        const id = crypto.randomUUID();
        await env.DB.prepare("INSERT INTO customers (id, store_id, name, phone, membership_code) VALUES (?, ?, ?, ?, ?)")
          .bind(id, storeId, name, phone, membership).run();
        return json({ message: "تمت إضافة الزبون", customer: { id, name, phone, membership_code: membership, points_balance: 0, status: "active" } }, 201);
      } catch (error) {
        const message = String(error?.message || "");
        if (/UNIQUE constraint failed: customers\.store_id, customers\.phone/i.test(message))
          return json({ error: "رقم الهاتف مسجل عندك من قبل" }, 409);
        if (/UNIQUE constraint failed: customers\.store_id, customers\.membership_code/i.test(message)) continue;
        throw error;
      }
    }
    return json({ error: "تعذر إنشاء رقم عضوية فريد، أعد المحاولة" }, 500);
  }
  const match = url.pathname.match(/^\/api\/customers\/([a-f0-9-]+)(?:\/(status))?$/i);
  if (match && request.method === "PATCH" && match[2] === "status") {
    const body = await readJson(request) || {};
    if (!["active", "disabled"].includes(body.status)) return json({ error: "حالة الزبون غير صالحة" }, 400);
    const result = await env.DB.prepare("UPDATE customers SET status = ?, updated_at = unixepoch() WHERE id = ? AND store_id = ?")
      .bind(body.status, match[1], storeId).run();
    if (!result.meta?.changes) return json({ error: "الزبون غير موجود" }, 404);
    return json({ message: "تم تحديث حالة الزبون" });
  }
  if (match && request.method === "DELETE" && !match[2]) {
    const result = await env.DB.prepare("DELETE FROM customers WHERE id = ? AND store_id = ?").bind(match[1], storeId).run();
    if (!result.meta?.changes) return json({ error: "الزبون غير موجود" }, 404);
    return json({ message: "تم حذف الزبون" });
  }
  return json({ error: "Method not allowed" }, 405);
}

async function handleMe(request, env) {
  const auth = await getAuthenticatedMerchant(request, env);
  if (!auth) return json({ error: "Unauthenticated or expired session" }, 401);
  const subscription = await env.DB.prepare(`SELECT plan, starts_at, expires_at, status FROM subscriptions
    WHERE merchant_id = ? ORDER BY created_at DESC LIMIT 1`).bind(auth.merchant.id).first();
  return json({ merchant: { id: auth.merchant.id, email: auth.merchant.email, username: auth.merchant.username,
    phone: auth.merchant.phone, status: auth.merchant.status, created_at: auth.merchant.created_at }, subscription: subscription || null });
}
async function handleUpdateProfile(request, env) {
  const auth = await getAuthenticatedMerchant(request, env);
  if (!auth) return json({ error: "انتهت الجلسة. سجّل الدخول من جديد." }, 401);
  const body = await readJson(request);
  if (!body) return json({ error: "بيانات غير صالحة" }, 400);
  const email = normalizeIdentity(body.email);
  const username = normalizeIdentity(body.username);
  const phone = String(body.phone ?? "").trim().replace(/[\s()-]/g, "");
  if (!validEmail(email)) return json({ error: "البريد الإلكتروني غير صالح" }, 400);
  if (!validUsername(username)) return json({ error: "اسم المستخدم يجب أن يكون من 3 إلى 30 حرفاً إنجليزياً أو أرقاماً أو . _ -" }, 400);
  if (!validPhone(phone)) return json({ error: "رقم الهاتف غير صالح" }, 400);
  try {
    await env.DB.prepare("UPDATE merchants SET email = ?, username = ?, phone = ?, updated_at = unixepoch() WHERE id = ?")
      .bind(email, username, phone, auth.merchant.id).run();
  } catch (error) {
    const message = String(error?.message || "");
    if (/UNIQUE constraint failed/i.test(message)) return json({ error: "البريد الإلكتروني أو اسم المستخدم أو الهاتف مستعمل من حساب آخر" }, 409);
    throw error;
  }
  return json({ message: "تم تحديث معلومات الحساب", merchant: { id: auth.merchant.id, email, username, phone, status: auth.merchant.status, created_at: auth.merchant.created_at } });
}
async function handleLogout(request, env) {
  const match = (request.headers.get("Authorization") || "").match(/^Bearer\s+([A-Za-z0-9_-]{30,})$/i);
  if (match) {
    const tokenHash = base64url(await sha256(match[1]));
    await env.DB.prepare("DELETE FROM auth_sessions WHERE token_hash = ?").bind(tokenHash).run();
  }
  return json({ message: "Signed out" });
}

const ADMIN_SESSION_TTL_SECONDS = 60 * 60 * 12;
function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  let diff = a.length ^ b.length;
  const length = Math.max(a.length, b.length);
  for (let i = 0; i < length; i++) diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return diff === 0;
}
async function createAdminSession(env) {
  const token = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const tokenHash = base64url(await sha256(token));
  const expiresAt = Math.floor(Date.now() / 1000) + ADMIN_SESSION_TTL_SECONDS;
  await env.DB.prepare("INSERT INTO admin_sessions (id, token_hash, expires_at) VALUES (?, ?, ?)")
    .bind(crypto.randomUUID(), tokenHash, expiresAt).run();
  return { token, expiresAt };
}
async function getAdminSession(request, env) {
  const match = (request.headers.get("Authorization") || "").match(/^Bearer\s+([A-Za-z0-9_-]{30,})$/i);
  if (!match) return null;
  const tokenHash = base64url(await sha256(match[1]));
  return await env.DB.prepare("SELECT id, expires_at FROM admin_sessions WHERE token_hash = ? AND expires_at > ? LIMIT 1")
    .bind(tokenHash, Math.floor(Date.now() / 1000)).first();
}
async function requireAdmin(request, env) {
  const session = await getAdminSession(request, env);
  return session ? session : null;
}
async function handleAdminLogin(request, env) {
  if (!env.ADMIN_PASSWORD) return json({ error: "Admin password secret is not configured in Cloudflare." }, 503);
  const body = await readJson(request);
  if (!body || typeof body.password !== "string" || !constantTimeEqual(body.password, env.ADMIN_PASSWORD))
    return json({ error: "كلمة مرور الإدارة غير صحيحة" }, 401);
  const session = await createAdminSession(env);
  return json({ message: "Admin signed in", token: session.token, expires_at: session.expiresAt });
}
async function handleAdminMe(request, env) {
  const session = await requireAdmin(request, env);
  if (!session) return json({ error: "Admin session expired. Please sign in again." }, 401);
  return json({ authenticated: true, expires_at: session.expires_at });
}
async function handleAdminLogout(request, env) {
  const match = (request.headers.get("Authorization") || "").match(/^Bearer\s+([A-Za-z0-9_-]{30,})$/i);
  if (match) {
    const tokenHash = base64url(await sha256(match[1]));
    await env.DB.prepare("DELETE FROM admin_sessions WHERE token_hash = ?").bind(tokenHash).run();
  }
  return json({ message: "Admin signed out" });
}
async function handleAdminMerchants(request, env) {
  const session = await requireAdmin(request, env);
  if (!session) return json({ error: "غير مصرح. سجّل دخول الإدارة." }, 401);
  const result = await env.DB.prepare(`
    SELECT m.id, m.email, m.username, m.phone, m.status, m.created_at,
      s.plan AS subscription_plan, s.status AS subscription_status,
      s.starts_at AS subscription_starts_at, s.expires_at AS subscription_expires_at
    FROM merchants m
    LEFT JOIN subscriptions s ON s.id = (
      SELECT s2.id FROM subscriptions s2 WHERE s2.merchant_id = m.id
      ORDER BY s2.created_at DESC LIMIT 1
    )
    ORDER BY m.created_at DESC
  `).all();
  return json({ merchants: result.results || [] });
}
async function handleAdminMerchantAction(request, env, merchantId, action) {
  const session = await requireAdmin(request, env);
  if (!session) return json({ error: "غير مصرح. سجّل دخول الإدارة." }, 401);
  const merchant = await env.DB.prepare("SELECT id FROM merchants WHERE id = ?").bind(merchantId).first();
  if (!merchant) return json({ error: "حساب التاجر غير موجود" }, 404);
  const body = await readJson(request) || {};
  if (action === "status") {
    const status = body.status;
    if (!["active", "suspended", "pending"].includes(status)) return json({ error: "حالة الحساب غير صالحة" }, 400);
    await env.DB.prepare("UPDATE merchants SET status = ? WHERE id = ?").bind(status, merchantId).run();
    return json({ message: "تم تحديث حالة الحساب", status });
  }
  if (action === "password") {
    const password = String(body.password || "");
    if (password.length < 8 || password.length > 128) return json({ error: "كلمة المرور يجب أن تكون بين 8 و128 حرفاً" }, 400);
    const passwordHash = await hashPassword(password);
    await env.DB.prepare("UPDATE merchants SET password_hash = ? WHERE id = ?").bind(passwordHash, merchantId).run();
    await env.DB.prepare("DELETE FROM auth_sessions WHERE merchant_id = ?").bind(merchantId).run();
    return json({ message: "تم تغيير كلمة المرور وإنهاء الجلسات القديمة" });
  }
  if (action === "subscription") {
    const plan = String(body.plan || "");
    const days = Number(body.duration_days || 0);
    if (!["monthly", "yearly", "lifetime", "trial"].includes(plan)) return json({ error: "نوع الاشتراك غير صالح" }, 400);
    if (plan === "trial" && (!Number.isInteger(days) || days < 1 || days > 3650)) return json({ error: "مدة التجربة يجب أن تكون بين يوم واحد و3650 يوماً" }, 400);
    const now = Math.floor(Date.now() / 1000);
    const duration = plan === "monthly" ? 30 : plan === "yearly" ? 365 : plan === "trial" ? days : null;
    const expiresAt = duration === null ? null : now + duration * 86400;
    const status = "active";
    await env.DB.prepare("INSERT INTO subscriptions (id, merchant_id, plan, starts_at, expires_at, status) VALUES (?, ?, ?, ?, ?, ?)")
      .bind(crypto.randomUUID(), merchantId, plan, now, expiresAt, status).run();
    await env.DB.prepare("UPDATE merchants SET status = 'active' WHERE id = ?").bind(merchantId).run();
    return json({ message: "تم تفعيل الاشتراك", plan, status, starts_at: now, expires_at: expiresAt });
  }
  if (action === "delete") {
    await env.DB.prepare("DELETE FROM merchants WHERE id = ?").bind(merchantId).run();
    return json({ message: "تم حذف حساب التاجر" });
  }
  return json({ error: "Admin action not found" }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: {
      "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization", "Access-Control-Max-Age": "86400", "Vary": "Origin"
    }});
    try {
      if (url.pathname === "/health" && request.method === "GET") {
        const result = await env.DB.prepare("SELECT 1 AS ok").first();
        return json({ status: "ok", service: "colony-loyalty-api", database: result?.ok === 1 ? "connected" : "unavailable" });
      }
      if (url.pathname === "/api/customers" && ["GET", "POST"].includes(request.method)) return await handleCustomers(request, env);
      if (url.pathname.match(/^\/api\/customers\/[a-f0-9-]+(?:\/status)?$/i) && ["PATCH", "DELETE"].includes(request.method)) return await handleCustomers(request, env);
      if (url.pathname === "/api/auth/register" && request.method === "POST") return await handleRegister(request, env);
      if (url.pathname === "/api/auth/login" && request.method === "POST") return await handleLogin(request, env);
      if (url.pathname === "/api/auth/me" && request.method === "GET") return await handleMe(request, env);
      if (url.pathname === "/api/auth/profile" && request.method === "PATCH") return await handleUpdateProfile(request, env);
      if (url.pathname === "/api/auth/logout" && request.method === "POST") return await handleLogout(request, env);
      if (url.pathname === "/api/admin/login" && request.method === "POST") return await handleAdminLogin(request, env);
      if (url.pathname === "/api/admin/me" && request.method === "GET") return await handleAdminMe(request, env);
      if (url.pathname === "/api/admin/logout" && request.method === "POST") return await handleAdminLogout(request, env);
      if (url.pathname === "/api/admin/merchants" && request.method === "GET") return await handleAdminMerchants(request, env);
      const adminAction = url.pathname.match(/^\/api\/admin\/merchants\/([a-f0-9-]+)\/(subscription|status|password)$/i);
      if (adminAction && request.method === "POST") return await handleAdminMerchantAction(request, env, adminAction[1], adminAction[2]);
      const adminDelete = url.pathname.match(/^\/api\/admin\/merchants\/([a-f0-9-]+)$/i);
      if (adminDelete && request.method === "DELETE") return await handleAdminMerchantAction(request, env, adminDelete[1], "delete");
      if ((request.method === "GET" || request.method === "HEAD") && env.ASSETS) return await env.ASSETS.fetch(request);
      return json({ error: "Not Found" }, 404);
    } catch (error) {
      console.error("COLONY_LOYALTY_API_ERROR", error?.stack || error?.message || String(error));
      return json({ error: "Internal server error" }, 500);
    }
  }
};
