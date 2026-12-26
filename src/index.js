const SESSION_TTL_SECONDS = 60 * 60 * 24 * 30;
const PBKDF2_ITERATIONS = 100000;
const encoder = new TextEncoder();

function json(data, status = 200, origin = "*") {
  return Response.json(data, { status, headers: {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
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
  const slugExists = await env.DB.prepare("SELECT id FROM stores WHERE lower(slug) = lower(?) LIMIT 1").bind(storeSlug).first();
  if (slugExists) {
    for (let attempt = 0; attempt < 10; attempt++) {
      storeSlug = `${username}-${crypto.randomUUID().slice(0, 8)}`;
      const collision = await env.DB.prepare("SELECT id FROM stores WHERE lower(slug) = lower(?) LIMIT 1").bind(storeSlug).first();
      if (!collision) break;
    }
  }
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


async function loyaltyAccess(request, env) {
  const access = await requireActiveMerchant(request, env);
  if (access.error) return { response: access.error };
  const store = await env.DB.prepare("SELECT * FROM stores WHERE merchant_id = ? LIMIT 1").bind(access.auth.merchant.id).first();
  if (!store) return { response: json({error:"لم يتم العثور على المتجر"},404) };
  return { store, merchant: access.auth.merchant };
}
async function handleLoyaltyApi(request, env) {
  const url = new URL(request.url), path = url.pathname, method = request.method;
  const publicMatch = path.match(/^\/api\/public\/store\/([a-z0-9._-]+)(?:\/(reviews|points))?$/i);
  if (publicMatch) {
    const slug = publicMatch[1], sub = publicMatch[2] || "";
    const storeMatches = await env.DB.prepare("SELECT id,name,slug FROM stores WHERE lower(slug) = lower(?) LIMIT 2").bind(slug).all();
    const matchingStores = storeMatches.results || [];
    if (matchingStores.length > 1) {
      console.error("PUBLIC_STORE_SLUG_COLLISION", { slug, count: matchingStores.length });
      return json({error:"رابط المتجر غير فريد. يرجى التواصل مع إدارة المنصة.", code:"STORE_SLUG_NOT_UNIQUE"},409);
    }
    const storeRow = matchingStores[0];
    if (!storeRow) return json({error:"المتجر غير موجود", code:"STORE_NOT_FOUND", slug},404);
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS store_profiles (
      store_id TEXT PRIMARY KEY REFERENCES stores(id) ON DELETE CASCADE,
      description TEXT NOT NULL DEFAULT '', phone TEXT NOT NULL DEFAULT '', address TEXT NOT NULL DEFAULT '',
      whatsapp TEXT NOT NULL DEFAULT '', facebook TEXT NOT NULL DEFAULT '', instagram TEXT NOT NULL DEFAULT '',
      primary_color TEXT NOT NULL DEFAULT '', secondary_color TEXT NOT NULL DEFAULT '',
      updated_at INTEGER NOT NULL DEFAULT (unixepoch())
    )`).run();
    const profile = await env.DB.prepare("SELECT description,phone,address,whatsapp,facebook,instagram,primary_color,secondary_color FROM store_profiles WHERE store_id=?").bind(storeRow.id).first();
    const store = { ...storeRow, ...(profile || {}) };
    if (method === "GET" && !sub) {
      const [settings, rewardSchema, offerSchema, rating] = await Promise.all([
        env.DB.prepare("SELECT points_per_amount,amount_unit FROM loyalty_settings WHERE store_id = ?").bind(store.id).first().catch(() => null),
        env.DB.prepare("PRAGMA table_info(rewards)").all(),
        env.DB.prepare("PRAGMA table_info(offers)").all(),
        env.DB.prepare("SELECT COUNT(*) AS count, ROUND(AVG(rating),1) AS average FROM reviews WHERE store_id = ?").bind(store.id).first().catch(() => ({count:0,average:null}))
      ]);
      const rewardColumns = (rewardSchema.results || []).map(column => column.name);
      const offerColumns = (offerSchema.results || []).map(column => column.name);
      const pickColumn = (columns, choices) => choices.find(name => columns.includes(name));
      const rewardName = pickColumn(rewardColumns, ["name","title","reward_name"]);
      const rewardCost = pickColumn(rewardColumns, ["points_cost","required_points","cost"]);
      const rewardDescription = pickColumn(rewardColumns, ["description","details"]);
      const rewardValue = pickColumn(rewardColumns, ["reward_value","value","gift_details"]);
      const rewardActive = pickColumn(rewardColumns, ["active","is_active","status"]);
      const rewardRows = rewardName && rewardCost
        ? await env.DB.prepare("SELECT * FROM rewards WHERE store_id=?").bind(store.id).all()
        : {results:[]};
      const rewards = (rewardRows.results || []).filter(row => !rewardActive || (rewardActive === "status" ? String(row[rewardActive]).toLowerCase() === "active" : Number(row[rewardActive]) === 1)).map(row => ({
        id: row.id,
        name: String(row[rewardName] ?? ""),
        description: String(rewardDescription ? row[rewardDescription] ?? "" : ""),
        points_cost: Number(row[rewardCost]) || 0,
        reward_type: String(row.reward_type ?? "custom_gift"),
        reward_value: String(rewardValue ? row[rewardValue] ?? "" : "")
      }));
      const offerTitle = pickColumn(offerColumns, ["title","name","offer_title"]);
      const offerDescription = pickColumn(offerColumns, ["description","details"]);
      const offerType = pickColumn(offerColumns, ["offer_type","type","kind"]);
      const offerPoints = pickColumn(offerColumns, ["bonus_points","points","extra_points"]);
      const offerTerms = pickColumn(offerColumns, ["terms","conditions","eligibility"]);
      const offerStart = pickColumn(offerColumns, ["starts_at","start_date","starts_on"]);
      const offerEnd = pickColumn(offerColumns, ["ends_at","end_date","ends_on"]);
      const offerActive = pickColumn(offerColumns, ["active","is_active","status"]);
      const offerSort = offerColumns.includes("created_at") ? "created_at DESC" : "rowid DESC";
      const offerRows = offerTitle
        ? await env.DB.prepare("SELECT * FROM offers WHERE store_id=? ORDER BY " + offerSort).bind(store.id).all()
        : {results:[]};
      const now = Math.floor(Date.now()/1000);
      const toTimestamp = value => {
        if (value == null || value === "") return null;
        const numeric = Number(value);
        if (Number.isFinite(numeric) && numeric > 0) return numeric > 100000000000 ? Math.floor(numeric/1000) : numeric;
        const parsed = Date.parse(String(value));
        return Number.isFinite(parsed) ? Math.floor(parsed/1000) : null;
      };
      const offers = (offerRows.results || []).filter(row => {
        if (offerActive && !(offerActive === "status" ? String(row[offerActive]).toLowerCase() === "active" : Number(row[offerActive]) === 1)) return false;
        const start = toTimestamp(offerStart ? row[offerStart] : null);
        const end = toTimestamp(offerEnd ? row[offerEnd] : null);
        return (start == null || start <= now) && (end == null || end > now);
      }).map(row => ({
        id: row.id,
        title: String(row[offerTitle] ?? ""),
        description: String(offerDescription ? row[offerDescription] ?? "" : ""),
        offer_type: String(offerType ? row[offerType] ?? "gift" : "gift"),
        bonus_points: Number(offerPoints ? row[offerPoints] : 0) || 0,
        terms: String(offerTerms ? row[offerTerms] ?? "" : ""),
        starts_at: offerStart ? row[offerStart] ?? null : null,
        ends_at: offerEnd ? row[offerEnd] ?? null : null
      }));
      return json({store,settings:settings||{points_per_amount:0,amount_unit:100},rewards,offers,rating:rating||{count:0,average:null}});
    }
    if (method === "POST" && sub === "points") {
      let lookupStage = "validation";
      try {
        const body = await readJson(request) || {};
        const phone = String(body.phone || "").trim().replace(/[\s()-]/g, "");
        const membership = String(body.membership_code || "").trim();
        if (!validPhone(phone) || !/^\d{4}$/.test(membership))
          return json({error:"أدخل رقم الهاتف ورقم العضوية المكوّنين من 4 أرقام بشكل صحيح"},400);
        lookupStage = "customer_lookup";
        const customer = await env.DB.prepare("SELECT id,name,phone,membership_code,points_balance FROM customers WHERE store_id=? AND phone=? AND membership_code=? AND status='active' LIMIT 1")
          .bind(store.id,phone,membership).first();
        if (!customer) return json({error:"لم نعثر على عضوية مطابقة. تحقق من رقم الهاتف ورقم العضوية."},404);
        lookupStage = "points_history";
        const historyResult = await env.DB.prepare("SELECT type,points,description,created_at FROM points_ledger WHERE store_id=? AND customer_id=? ORDER BY created_at DESC LIMIT 20").bind(store.id,customer.id).all();
        lookupStage = "active_rewards";
        const rewardSchema = await env.DB.prepare("PRAGMA table_info(rewards)").all();
        const rewardColumns = (rewardSchema.results || []).map(column => column.name);
        const has = column => rewardColumns.includes(column);
        const rewardName = has("name") ? "name" : has("title") ? "title" : has("reward_name") ? "reward_name" : null;
        const rewardDescription = has("description") ? "description" : null;
        const rewardCost = has("points_cost") ? "points_cost" : has("required_points") ? "required_points" : has("cost") ? "cost" : null;
        const rewardValue = has("reward_value") ? "reward_value" : has("value") ? "value" : null;
        if (!rewardName || !rewardCost) throw new Error("REWARDS_SCHEMA_MISMATCH: " + rewardColumns.join(","));
        const activeFilter = has("active") ? " AND active=1" : "";
        const rewardsSql = "SELECT " + rewardName + " AS name," + (rewardDescription || "''") + " AS description," + rewardCost + " AS points_cost," + (rewardValue || "''") + " AS reward_value FROM rewards WHERE store_id=?" + activeFilter + " ORDER BY " + rewardCost;
        const rewardsResult = await env.DB.prepare(rewardsSql).bind(store.id).all();
        return json({customer:{name:customer.name,points_balance:Number(customer.points_balance)||0},history:historyResult.results||[],rewards:rewardsResult.results||[]});
      } catch (error) {
        console.error("PUBLIC_POINTS_LOOKUP_ERROR", error?.stack || error?.message || String(error));
        return json({error:"تعذر جلب رصيد النقاط.",code:"PUBLIC_POINTS_LOOKUP_FAILED",stage:lookupStage,detail:String(error?.message||error).slice(0,180)},500);
      }
    }
    if (method === "POST" && sub === "reviews") {
      const body = await readJson(request) || {};
      const phone = String(body.phone || "").trim().replace(/[\s()-]/g, "");
      const membership = String(body.membership_code || "").trim();
      const comment = String(body.comment || "").trim().slice(0,1000);
      const rating = Number(body.rating);
      if (!validPhone(phone) || !/^\d{4}$/.test(membership) || !Number.isInteger(rating) || rating < 1 || rating > 5)
        return json({error:"أدخل رقم هاتفك ورقم عضويتك الصحيحين واختر تقييماً من 1 إلى 5 نجوم"},400);
      const customer = await env.DB.prepare("SELECT id,name FROM customers WHERE store_id=? AND phone=? AND membership_code=? AND status='active' LIMIT 1")
        .bind(store.id,phone,membership).first();
      if (!customer) return json({error:"هذه الخدمة مخصصة لزبائن المتجر المسجلين. تحقق من رقم الهاتف ورقم العضوية."},403);
      await env.DB.prepare("INSERT INTO reviews (id,store_id,customer_id,rating,comment) VALUES (?,?,?,?,?) ON CONFLICT(store_id,customer_id) DO UPDATE SET rating=excluded.rating,comment=excluded.comment,updated_at=unixepoch()")
        .bind(crypto.randomUUID(),store.id,customer.id,rating,comment).run();
      return json({message:"شكراً لك، تم حفظ تقييمك"});
    }
  }
  const access = await loyaltyAccess(request,env);
  if (access.response) return access.response;
  const {store,merchant}=access, sid=store.id;
  if (path === "/api/loyalty/settings") {
    try {
      if (method === "GET") {
        let row = await env.DB.prepare("SELECT id,points_per_amount,amount_unit FROM loyalty_settings WHERE store_id=? ORDER BY created_at DESC LIMIT 1").bind(sid).first();
        if (!row) {
          await env.DB.prepare("INSERT INTO loyalty_settings (id,store_id,points_per_amount,amount_unit,created_at,updated_at) VALUES (?,?,0,100,unixepoch(),unixepoch())").bind(crypto.randomUUID(),sid).run();
          row = await env.DB.prepare("SELECT id,points_per_amount,amount_unit FROM loyalty_settings WHERE store_id=? ORDER BY created_at DESC LIMIT 1").bind(sid).first();
        }
        return json({settings:{points_per_amount:Number(row?.points_per_amount)||0,amount_unit:Number(row?.amount_unit)||100}});
      }
      if (method === "PATCH") {
        const b=await readJson(request)||{}, rate=Number(b.points_per_amount), unit=Number(b.amount_unit);
        if (!Number.isFinite(rate)||rate<0||rate>100000||!Number.isInteger(unit)||unit<1||unit>100000000) return json({error:"إعدادات النقاط غير صالحة"},400);
        const existing = await env.DB.prepare("SELECT id FROM loyalty_settings WHERE store_id=? ORDER BY created_at DESC LIMIT 1").bind(sid).first();
        if (existing) {
          await env.DB.prepare("UPDATE loyalty_settings SET points_per_amount=?,amount_unit=?,updated_at=unixepoch() WHERE store_id=?").bind(rate,unit,sid).run();
        } else {
          await env.DB.prepare("INSERT INTO loyalty_settings (id,store_id,points_per_amount,amount_unit,created_at,updated_at) VALUES (?,?,?,?,unixepoch(),unixepoch())").bind(crypto.randomUUID(),sid,rate,unit).run();
        }
        const saved = await env.DB.prepare("SELECT points_per_amount,amount_unit FROM loyalty_settings WHERE store_id=? ORDER BY created_at DESC LIMIT 1").bind(sid).first();
        if (!saved || Number(saved.points_per_amount)!==rate || Number(saved.amount_unit)!==unit) return json({error:"تعذر التحقق من حفظ إعدادات النقاط"},500);
        return json({message:"تم حفظ قاعدة النقاط",settings:saved});
      }
    } catch (error) {
      console.error("LOYALTY_SETTINGS_ERROR", error?.stack || error?.message || String(error));
      return json({error:"فشل إعدادات الولاء: "+String(error?.message||error).slice(0,220)},500);
    }
  }
  if (path === "/api/store") {
    const fields=["description","phone","address","whatsapp","facebook","instagram","primary_color","secondary_color"];
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS store_profiles (
      store_id TEXT PRIMARY KEY REFERENCES stores(id) ON DELETE CASCADE,
      description TEXT NOT NULL DEFAULT '', phone TEXT NOT NULL DEFAULT '', address TEXT NOT NULL DEFAULT '',
      whatsapp TEXT NOT NULL DEFAULT '', facebook TEXT NOT NULL DEFAULT '', instagram TEXT NOT NULL DEFAULT '',
      primary_color TEXT NOT NULL DEFAULT '', secondary_color TEXT NOT NULL DEFAULT '',
      updated_at INTEGER NOT NULL DEFAULT (unixepoch())
    )`).run();
    const profile = await env.DB.prepare("SELECT description,phone,address,whatsapp,facebook,instagram,primary_color,secondary_color FROM store_profiles WHERE store_id=?").bind(sid).first();
    const currentStore = { ...store, ...(profile || {}) };
    if (method === "GET") return json({store:currentStore});
    if (method === "PATCH") {
      const b=await readJson(request)||{};
      const name=String(b.name??store.name??merchant.username??"").trim();
      const requestedSlug=String(b.slug??store.slug??"").trim().toLowerCase();
      const slugPattern=/^[a-z0-9][a-z0-9._-]{2,59}$/;
      const currentSlug=String(store.slug??merchant.username??"").trim().toLowerCase();
      const slug=slugPattern.test(requestedSlug)?requestedSlug:currentSlug;
      if(name.length<2||name.length>100) return json({error:"اسم المتجر يجب أن يكون بين حرفين و100 حرف"},400);
      if(!slugPattern.test(slug)) return json({error:"تعذر إنشاء رابط تلقائي صالح لهذا المتجر. حدّث اسم المستخدم إلى أحرف إنجليزية أو أرقام."},400);
      const vals=fields.map(k=>String(b[k]??currentStore[k]??"").trim());
      const slugOwner = await env.DB.prepare("SELECT id FROM stores WHERE lower(slug)=lower(?) AND id<>? LIMIT 1").bind(slug,sid).first();
      if (slugOwner) return json({error:"رابط المتجر مستعمل من متجر آخر"},409);
      try {
        await env.DB.prepare("UPDATE stores SET name=?,slug=? WHERE id=? AND merchant_id=?").bind(name,slug,sid,merchant.id).run();
      } catch(e) { if(/UNIQUE constraint/i.test(String(e.message))) return json({error:"رابط المتجر مستعمل من متجر آخر"},409); throw e; }
      await env.DB.prepare(`INSERT INTO store_profiles (store_id,description,phone,address,whatsapp,facebook,instagram,primary_color,secondary_color,updated_at)
        VALUES (?,?,?,?,?,?,?,?,?,unixepoch())
        ON CONFLICT(store_id) DO UPDATE SET description=excluded.description,phone=excluded.phone,address=excluded.address,
        whatsapp=excluded.whatsapp,facebook=excluded.facebook,instagram=excluded.instagram,
        primary_color=excluded.primary_color,secondary_color=excluded.secondary_color,updated_at=unixepoch()`)
        .bind(sid,...vals).run();
      const savedStore=await env.DB.prepare("SELECT id,name,slug FROM stores WHERE id=? AND merchant_id=?").bind(sid,merchant.id).first();
      const savedProfile=await env.DB.prepare("SELECT description,phone,address,whatsapp,facebook,instagram,primary_color,secondary_color FROM store_profiles WHERE store_id=?").bind(sid).first();
      const saved={...savedStore,...(savedProfile||{})};
      const expected=Object.fromEntries(["name","slug",...fields].map((key,i)=>[key,[name,slug,...vals][i]]));
      const mismatches=Object.entries(expected).filter(([key,value])=>String(saved[key]??"")!==value).map(([key])=>key);
      if(!savedStore||mismatches.length) return json({error:"تعذّر التحقق من حفظ بيانات المتجر: "+mismatches.join(", ")},500);
      return json({message:slug===requestedSlug?"تم حفظ بيانات المتجر والتحقق منها بنجاح":"تم حفظ بيانات المتجر مع الإبقاء على رابط المتجر السابق لأنه غير صالح كرابط إنجليزي.",store:saved});
    }
  }
  if (path === "/api/purchases") {
    if (method === "GET") {
      const rows=await env.DB.prepare("SELECT p.*,c.name AS customer_name,c.phone AS customer_phone,c.membership_code FROM purchases p JOIN customers c ON c.id=p.customer_id WHERE p.store_id=? ORDER BY p.created_at DESC LIMIT 300").bind(sid).all();
      return json({purchases:rows.results||[]});
    }
    if (method === "POST") {
      const b=await readJson(request)||{}, amount=Number(b.amount), customerId=String(b.customer_id||""), note=String(b.note||"").trim().slice(0,500);
      if (!Number.isFinite(amount)||amount<=0||amount>1000000000) return json({error:"قيمة الشراء غير صالحة"},400);
      const customer=await env.DB.prepare("SELECT id,status FROM customers WHERE id=? AND store_id=?").bind(customerId,sid).first();
      if (!customer||customer.status!=="active") return json({error:"الزبون غير موجود أو ملفه معطل"},404);
      await env.DB.prepare("INSERT OR IGNORE INTO loyalty_settings (id,store_id,points_per_amount,amount_unit,created_at,updated_at) VALUES (?,?,0,100,unixepoch(),unixepoch())").bind(crypto.randomUUID(),sid).run();
      const settings=await env.DB.prepare("SELECT points_per_amount,amount_unit FROM loyalty_settings WHERE store_id=?").bind(sid).first();
      const rate=Number(settings?.points_per_amount)||0, unit=Number(settings?.amount_unit)||100;
      const points=rate>0?Math.floor(amount/unit*rate):0;
      const id=crypto.randomUUID(), invoice="CL-"+Date.now().toString(36).toUpperCase()+"-"+crypto.randomUUID().slice(0,5).toUpperCase();
      const statements=[env.DB.prepare("INSERT INTO purchases (id,store_id,customer_id,product_name,unit_price,quantity,total_amount,invoice_number,amount,points_earned,note,status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)").bind(id,sid,customerId,"شراء",amount,1,amount,invoice,amount,points,note,"completed")];
      if(points>0){statements.push(env.DB.prepare("UPDATE customers SET points_balance=points_balance+?,updated_at=unixepoch() WHERE id=? AND store_id=? AND status='active'").bind(points,customerId,sid));statements.push(env.DB.prepare("INSERT INTO points_ledger (id,store_id,customer_id,reference_id,type,points,description,created_at) VALUES (?,?,?,?,?,?,?,unixepoch())").bind(crypto.randomUUID(),sid,customerId,id,"earn",points,"نقاط مشتريات "+invoice));}
      try {
        await env.DB.batch(statements);
      } catch (error) {
        console.error("COLONY_LOYALTY_PURCHASE_SAVE_ERROR", error?.stack || error?.message || String(error));
        const detail = String(error?.message || "Database write failed").slice(0, 240);
        return json({error:"تعذر حفظ عملية الشراء: " + detail, code:"PURCHASE_SAVE_FAILED"},500);
      }
      return json({message:"تم تسجيل الشراء",purchase:{id,invoice_number:invoice,amount,points_earned:points}},201);
    }
  }
  const purchaseMatch=path.match(/^\/api\/purchases\/([a-f0-9-]+)$/i);
  if(purchaseMatch && (method==="PATCH" || method==="DELETE")){
    const purchase=await env.DB.prepare("SELECT id,customer_id,amount,points_earned,invoice_number FROM purchases WHERE id=? AND store_id=?").bind(purchaseMatch[1],sid).first();
    if(!purchase)return json({error:"الفاتورة غير موجودة"},404);
    const customer=await env.DB.prepare("SELECT id,points_balance FROM customers WHERE id=? AND store_id=?").bind(purchase.customer_id,sid).first();
    if(!customer)return json({error:"الزبون المرتبط بالفاتورة غير موجود"},404);
    const oldPoints=Number(purchase.points_earned)||0;
    if(method==="PATCH"){
      const b=await readJson(request)||{},amount=Number(b.amount),note=String(b.note||"").trim().slice(0,500);
      if(!Number.isFinite(amount)||amount<=0||amount>1000000000)return json({error:"قيمة الشراء غير صالحة"},400);
      const settings=await env.DB.prepare("SELECT points_per_amount,amount_unit FROM loyalty_settings WHERE store_id=?").bind(sid).first();
      const rate=Number(settings?.points_per_amount)||0,unit=Number(settings?.amount_unit)||100;
      const newPoints=rate>0?Math.floor(amount/unit*rate):0,delta=newPoints-oldPoints;
      if(Number(customer.points_balance)+delta<0)return json({error:"لا يمكن تعديل الفاتورة لأن رصيد الزبون الحالي لا يكفي لتصحيح النقاط المكتسبة سابقاً"},409);
      const statements=[
        env.DB.prepare("UPDATE purchases SET amount=?,unit_price=?,total_amount=?,points_earned=?,note=?,updated_at=unixepoch() WHERE id=? AND store_id=?").bind(amount,amount,amount,newPoints,note,purchase.id,sid),
        env.DB.prepare("UPDATE customers SET points_balance=points_balance+?,updated_at=unixepoch() WHERE id=? AND store_id=? AND points_balance+?>=0").bind(delta,purchase.customer_id,sid,delta)
      ];
      if(delta!==0)statements.push(env.DB.prepare("INSERT INTO points_ledger (id,store_id,customer_id,reference_id,type,points,description,created_at) VALUES (?,?,?,?,?,?,?,unixepoch())").bind(crypto.randomUUID(),sid,purchase.customer_id,purchase.id,"adjust",delta,"تصحيح نقاط الفاتورة "+purchase.invoice_number));
      await env.DB.batch(statements);
      return json({message:"تم تعديل الفاتورة وتحديث النقاط",purchase:{id:purchase.id,amount,points_earned:newPoints}});
    }
    const reversal=-oldPoints;
    if(Number(customer.points_balance)+reversal<0)return json({error:"لا يمكن حذف الفاتورة لأن الزبون استعمل جزءاً من نقاطها. صحّح رصيد النقاط أولاً."},409);
    const statements=[
      env.DB.prepare("DELETE FROM purchases WHERE id=? AND store_id=?").bind(purchase.id,sid),
      env.DB.prepare("UPDATE customers SET points_balance=points_balance+?,updated_at=unixepoch() WHERE id=? AND store_id=? AND points_balance+?>=0").bind(reversal,purchase.customer_id,sid,reversal)
    ];
    if(oldPoints>0)statements.push(env.DB.prepare("INSERT INTO points_ledger (id,store_id,customer_id,reference_id,type,points,description,created_at) VALUES (?,?,?,?,?,?,?,unixepoch())").bind(crypto.randomUUID(),sid,purchase.customer_id,purchase.id,"adjust",-oldPoints,"إلغاء نقاط الفاتورة المحذوفة "+purchase.invoice_number));
    await env.DB.batch(statements);
    return json({message:"تم حذف الفاتورة وإلغاء نقاطها"});
  }
  if (path === "/api/points/redeem" && method === "POST") {
    const b=await readJson(request)||{}, customerId=String(b.customer_id||""), points=Number(b.points), note=String(b.note||"استبدال نقاط").trim().slice(0,300);
    if(!Number.isInteger(points)||points<1||points>100000000) return json({error:"عدد النقاط غير صالح"},400);
    const c=await env.DB.prepare("SELECT id,status,points_balance FROM customers WHERE id=? AND store_id=?").bind(customerId,sid).first();
    if(!c||c.status!=="active") return json({error:"الزبون غير موجود أو ملفه معطل"},404);
    if(Number(c.points_balance)<points) return json({error:"رصيد النقاط غير كافٍ"},400);
    const results=await env.DB.batch([
      env.DB.prepare("UPDATE customers SET points_balance=points_balance-?,updated_at=unixepoch() WHERE id=? AND store_id=? AND status='active' AND points_balance>=?").bind(points,customerId,sid,points),
      env.DB.prepare("INSERT INTO points_ledger (id,store_id,customer_id,type,points,description,created_at) VALUES (?,?,?,?,?,?,unixepoch())").bind(crypto.randomUUID(),sid,customerId,"redeem",-points,note)
    ]);
    if(!results[0]?.meta?.changes) return json({error:"رصيد النقاط غير كافٍ"},409);
    return json({message:"تم خصم النقاط بنجاح",balance:Number(c.points_balance)-points});
  }
  if (path === "/api/points/adjust" && method === "POST") {
    const b=await readJson(request)||{}, customerId=String(b.customer_id||""), points=Number(b.points), note=String(b.note||"تعديل يدوي").trim().slice(0,300);
    if(!Number.isInteger(points)||points===0||Math.abs(points)>100000000) return json({error:"قيمة التعديل غير صالحة"},400);
    const c=await env.DB.prepare("SELECT id,status,points_balance FROM customers WHERE id=? AND store_id=?").bind(customerId,sid).first();
    if(!c||c.status!=="active") return json({error:"الزبون غير موجود أو ملفه معطل"},404);
    if(Number(c.points_balance)+points<0) return json({error:"لا يمكن أن يصبح الرصيد سالباً"},400);
    const results=await env.DB.batch([
      env.DB.prepare("UPDATE customers SET points_balance=points_balance+?,updated_at=unixepoch() WHERE id=? AND store_id=? AND status='active' AND points_balance+?>=0").bind(points,customerId,sid,points),
      env.DB.prepare("INSERT INTO points_ledger (id,store_id,customer_id,type,points,description,created_at) VALUES (?,?,?,?,?,?,unixepoch())").bind(crypto.randomUUID(),sid,customerId,"adjust",points,note)
    ]);
    if(!results[0]?.meta?.changes) return json({error:"تعذر تعديل الرصيد"},409);
    return json({message:"تم تعديل رصيد النقاط",balance:Number(c.points_balance)+points});
  }
  if (path === "/api/points/history" && method === "GET") {
    const rows=await env.DB.prepare("SELECT l.*,l.type AS entry_type,l.description AS note,l.reference_id AS purchase_id,c.name AS customer_name,c.membership_code FROM points_ledger l JOIN customers c ON c.id=l.customer_id WHERE l.store_id=? ORDER BY l.created_at DESC LIMIT 300").bind(sid).all();
    return json({entries:rows.results||[]});
  }
  if (path === "/api/rewards") {
    try {
    const schema = await env.DB.prepare("PRAGMA table_info(rewards)").all();
    const columns = (schema.results || []).map(column => column.name);
    const has = name => columns.includes(name);
    const nameCol = ["name","title","reward_name"].find(has);
    const costCol = ["points_cost","required_points","cost"].find(has);
    const descriptionCol = ["description","details"].find(has);
    const valueCol = ["reward_value","value","gift_details"].find(has);
    const activeCol = ["active","is_active","status"].find(has);
    if (!has("id") || !has("store_id") || !nameCol || !costCol) {
      return json({error:"بنية جدول المكافآت غير متوافقة",detail:columns.join(",")},500);
    }
    if (method === "GET") {
      const sort = has("created_at") ? "created_at DESC" : has("id") ? "rowid DESC" : nameCol;
      const result = await env.DB.prepare("SELECT * FROM rewards WHERE store_id=? ORDER BY " + sort).bind(sid).all();
      const rewards = (result.results || []).map(row => ({
        ...row,
        id: row.id,
        name: String(row[nameCol] ?? ""),
        description: String(descriptionCol ? row[descriptionCol] ?? "" : ""),
        points_cost: Number(row[costCol]) || 0,
        reward_value: String(valueCol ? row[valueCol] ?? "" : ""),
        active: activeCol ? (row[activeCol] === "active" ? 1 : Number(row[activeCol]) ? 1 : 0) : 1
      }));
      return json({rewards});
    }
    if (method === "POST") {
      const body = await readJson(request) || {};
      const name = String(body.name || "").trim(), cost = Number(body.points_cost);
      if (name.length < 2 || name.length > 100 || !Number.isInteger(cost) || cost < 1)
        return json({error:"اسم المكافأة وعدد نقاط صحيح مطلوبان"},400);
      const values = {id:crypto.randomUUID(),store_id:sid};
      values[nameCol] = name;
      if (descriptionCol) values[descriptionCol] = String(body.description || "").slice(0,500);
      values[costCol] = cost;
      if (valueCol) values[valueCol] = String(body.reward_value || "").slice(0,200);
      if (has("reward_type")) { const allowedTypes = ["percentage_discount", "free_product", "free_service", "fixed_discount", "custom_gift"]; const requestedType = String(body.reward_type || "custom_gift"); values.reward_type = requestedType === "gift" || !allowedTypes.includes(requestedType) ? "custom_gift" : requestedType; }
      if (activeCol) values[activeCol] = activeCol === "status" ? "active" : 1;
      const insertColumns = Object.keys(values).filter(has);
      const sql = "INSERT INTO rewards (" + insertColumns.join(",") + ") VALUES (" + insertColumns.map(() => "?").join(",") + ")";
      await env.DB.prepare(sql).bind(...insertColumns.map(column => values[column])).run();
      return json({message:"تمت إضافة المكافأة",id:values.id},201);
    }
    } catch (error) {
      console.error("REWARDS_API_ERROR", error?.stack || error?.message || String(error));
      return json({error:"فشل التعامل مع المكافآت",detail:String(error?.message||error).slice(0,220)},500);
    }
  }
  const rewardMatch=path.match(/^\/api\/rewards\/([a-f0-9-]+)$/i);
  if(rewardMatch&&method==="PATCH"){
    const body=await readJson(request)||{};
    const schema=await env.DB.prepare("PRAGMA table_info(rewards)").all();
    const columns=(schema.results||[]).map(column=>column.name);
    const activeCol=["active","is_active","status"].find(column=>columns.includes(column));
    if(!activeCol)return json({error:"جدول المكافآت لا يحتوي على حقل الحالة"},500);
    const value=activeCol==="status"?(body.active?"active":"inactive"):(body.active?1:0);
    const result=await env.DB.prepare("UPDATE rewards SET "+activeCol+"=? WHERE id=? AND store_id=?").bind(value,rewardMatch[1],sid).run();
    return json({message:result.meta?.changes?"تم تحديث المكافأة":"المكافأة غير موجودة"});
  }
  if(rewardMatch&&method==="DELETE"){
    await env.DB.prepare("DELETE FROM rewards WHERE id=? AND store_id=?").bind(rewardMatch[1],sid).run();
    return json({message:"تم حذف المكافأة"});
  }
  if(path==="/api/rewards/redeem"&&method==="POST"){const b=await readJson(request)||{},customerId=String(b.customer_id||""),rewardId=String(b.reward_id||"");const [c,r]=await Promise.all([env.DB.prepare("SELECT id,status,points_balance FROM customers WHERE id=? AND store_id=?").bind(customerId,sid).first(),env.DB.prepare("SELECT id,name,points_cost FROM rewards WHERE id=? AND store_id=? AND active=1").bind(rewardId,sid).first()]);if(!c||c.status!=="active"||!r)return json({error:"الزبون أو المكافأة غير متاح"},404);if(Number(c.points_balance)<Number(r.points_cost))return json({error:"رصيد النقاط غير كافٍ"},400);const rid=crypto.randomUUID();const results=await env.DB.batch([env.DB.prepare("UPDATE customers SET points_balance=points_balance-?,updated_at=unixepoch() WHERE id=? AND store_id=? AND status='active' AND points_balance>=?").bind(r.points_cost,customerId,sid,r.points_cost),env.DB.prepare("INSERT INTO redemptions (id,store_id,customer_id,reward_id,points_spent) VALUES (?,?,?,?,?)").bind(rid,sid,customerId,rewardId,r.points_cost),env.DB.prepare("INSERT INTO points_ledger (id,store_id,customer_id,type,points,description) VALUES (?,?,?,?,?,?)").bind(crypto.randomUUID(),sid,customerId,"redeem",-r.points_cost,"استبدال مكافأة: "+r.name)]);if(!results[0]?.meta?.changes)return json({error:"رصيد النقاط غير كافٍ"},409);return json({message:"تم تسليم المكافأة وخصم النقاط"});}
  if(path==="/api/offers"){
    try {
      const schema = await env.DB.prepare("PRAGMA table_info(offers)").all();
      const info = schema.results || [];
      const columns = info.map(column => column.name);
      const has = name => columns.includes(name);
      const pick = names => names.find(has);
      const titleCol = pick(["title","name","offer_title"]);
      const descriptionCol = pick(["description","details"]);
      const typeCol = pick(["offer_type","type","kind"]);
      const pointsCol = pick(["bonus_points","points","extra_points"]);
      const termsCol = pick(["terms","conditions","eligibility"]);
      const startCol = pick(["starts_at","start_date","starts_on"]);
      const endCol = pick(["ends_at","end_date","ends_on"]);
      const activeCol = pick(["active","is_active","status"]);
      if (!has("id") || !has("store_id") || !titleCol) {
        return json({error:"بنية جدول العروض غير متوافقة",detail:columns.join(",")},500);
      }
      if(method==="GET"){
        const sort = has("created_at") ? "created_at DESC" : "rowid DESC";
        const result = await env.DB.prepare("SELECT * FROM offers WHERE store_id=? ORDER BY "+sort).bind(sid).all();
        const offers = (result.results || []).map(row => ({
          ...row,
          title: String(row[titleCol] ?? ""),
          description: String(descriptionCol ? row[descriptionCol] ?? "" : ""),
          offer_type: String(typeCol ? row[typeCol] ?? "gift" : "gift"),
          bonus_points: Number(pointsCol ? row[pointsCol] : 0) || 0,
          terms: String(termsCol ? row[termsCol] ?? "" : ""),
          starts_at: startCol ? row[startCol] ?? null : null,
          ends_at: endCol ? row[endCol] ?? null : null,
          active: activeCol ? (row[activeCol] === "active" ? 1 : Number(row[activeCol]) ? 1 : 0) : 1
        }));
        return json({offers});
      }
      if(method==="POST"){
        const b=await readJson(request)||{},title=String(b.title||"").trim(),type=String(b.offer_type||"gift");
        if(title.length<2||title.length>120||!["gift","bonus_points"].includes(type))return json({error:"بيانات العرض غير صالحة"},400);
        const start=b.starts_at?Math.floor(new Date(b.starts_at).getTime()/1000):null;
        const end=b.ends_at?Math.floor(new Date(b.ends_at).getTime()/1000):null;
        if((b.starts_at&&!Number.isFinite(start))||(b.ends_at&&!Number.isFinite(end)))return json({error:"تاريخ العرض غير صالح"},400);
        if(end&&start&&end<=start)return json({error:"تاريخ نهاية العرض يجب أن يكون بعد بدايته"},400);
        const values={id:crypto.randomUUID(),store_id:sid};
        values[titleCol]=title;
        if(descriptionCol)values[descriptionCol]=String(b.description||"").slice(0,500);
        if(typeCol)values[typeCol]=type;
        if(pointsCol)values[pointsCol]=Math.max(0,Math.floor(Number(b.bonus_points)||0));
        if(termsCol)values[termsCol]=String(b.terms||"").slice(0,500);
        if(startCol)values[startCol]=start;
        if(endCol)values[endCol]=end;
        if(activeCol)values[activeCol]=activeCol==="status"?"active":1;
        if(has("created_at"))values.created_at=Math.floor(Date.now()/1000);
        if(has("updated_at"))values.updated_at=Math.floor(Date.now()/1000);
        const missingRequired=info.filter(column=>column.notnull&&!column.dflt_value&&!column.pk&&!Object.prototype.hasOwnProperty.call(values,column.name));
        if(missingRequired.length)return json({error:"جدول العروض يحتوي حقولاً إلزامية غير معروفة",detail:missingRequired.map(column=>column.name).join(",")},500);
        const insertColumns=Object.keys(values).filter(has);
        const sql="INSERT INTO offers ("+insertColumns.join(",")+") VALUES ("+insertColumns.map(()=>"?").join(",")+")";
        await env.DB.prepare(sql).bind(...insertColumns.map(column=>values[column])).run();
        return json({message:"تم إنشاء العرض"},201);
      }
      return json({error:"Method not allowed"},405);
    } catch(error) {
      console.error("OFFERS_API_ERROR",error?.stack||error?.message||String(error));
      return json({error:"فشل التعامل مع العروض",detail:String(error?.message||error).slice(0,220)},500);
    }
  }
  const offerMatch=path.match(/^\/api\/offers\/([a-f0-9-]+)$/i);
  if(offerMatch&&method==="PATCH"){const b=await readJson(request)||{};await env.DB.prepare("UPDATE offers SET active=?,updated_at=unixepoch() WHERE id=? AND store_id=?").bind(b.active?1:0,offerMatch[1],sid).run();return json({message:"تم تحديث العرض"});}
  if(offerMatch&&method==="DELETE"){await env.DB.prepare("DELETE FROM offers WHERE id=? AND store_id=?").bind(offerMatch[1],sid).run();return json({message:"تم حذف العرض"});}
  if(path==="/api/reviews"&&method==="GET"){const r=await env.DB.prepare("SELECT * FROM reviews WHERE store_id=? ORDER BY created_at DESC LIMIT 300").bind(sid).all();const avg=await env.DB.prepare("SELECT COUNT(*) AS count,ROUND(AVG(rating),1) AS average FROM reviews WHERE store_id=?").bind(sid).first();return json({reviews:r.results||[],rating:avg});}
  const reviewMatch=path.match(/^\/api\/reviews\/([a-f0-9-]+)$/i);
  if(reviewMatch&&method==="PATCH"){const b=await readJson(request)||{};await env.DB.prepare("UPDATE reviews SET merchant_reply=?,replied_at=unixepoch() WHERE id=? AND store_id=?").bind(String(b.reply||"").trim().slice(0,1000),reviewMatch[1],sid).run();return json({message:"تم حفظ الرد"});}
  if(path==="/api/reports"&&method==="GET"){
    const [customers,purchases,points,rewards,monthly]=await Promise.all([
      env.DB.prepare("SELECT COUNT(*) AS total,SUM(CASE WHEN status='active' THEN 1 ELSE 0 END) AS active FROM customers WHERE store_id=?").bind(sid).first(),
      env.DB.prepare("SELECT COUNT(*) AS count,COALESCE(SUM(amount),0) AS revenue,COALESCE(SUM(points_earned),0) AS earned FROM purchases WHERE store_id=?").bind(sid).first(),
      env.DB.prepare("SELECT COALESCE(SUM(CASE WHEN points>0 THEN points ELSE 0 END),0) AS issued,COALESCE(SUM(CASE WHEN points<0 THEN -points ELSE 0 END),0) AS redeemed FROM points_ledger WHERE store_id=?").bind(sid).first(),
      env.DB.prepare("SELECT COUNT(*) AS count FROM redemptions WHERE store_id=?").bind(sid).first(),
      env.DB.prepare("SELECT strftime('%Y-%m',created_at,'unixepoch') AS month,COUNT(*) AS purchases,COALESCE(SUM(amount),0) AS revenue FROM purchases WHERE store_id=? AND created_at>=unixepoch('now','-6 months') GROUP BY month ORDER BY month").bind(sid).all()
    ]);
    return json({customers,purchases,points,rewards,monthly:monthly.results||[]});
  }
  return json({error:"Not Found"},404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: {
      "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization", "Access-Control-Max-Age": "86400", "Vary": "Origin"
    }});
    try {
      if (url.pathname === "/health" && request.method === "GET") {
        const result = await env.DB.prepare("SELECT 1 AS ok").first();
        return json({ status: "ok", service: "colony-loyalty-api", database: result?.ok === 1 ? "connected" : "unavailable" });
      }
      if (/^\/api\/purchases(?:\/[a-f0-9-]+)?$/i.test(url.pathname)) {
        try {
          return await handleLoyaltyApi(request, env);
        } catch (error) {
          console.error("COLONY_LOYALTY_PURCHASE_ROUTE_ERROR", error?.stack || error?.message || String(error));
          const detail = String(error?.message || "Unknown purchase route error").slice(0, 240);
          return json({ error: "خطأ أثناء معالجة طلب المشتريات: " + detail, code: "PURCHASE_ROUTE_ERROR" }, 500);
        }
      }
      if (url.pathname.startsWith("/api/public/store/") || url.pathname.startsWith("/api/loyalty/") || url.pathname.startsWith("/api/store") || url.pathname.startsWith("/api/points/") || url.pathname.startsWith("/api/rewards") || url.pathname.startsWith("/api/offers") || url.pathname.startsWith("/api/reviews") || url.pathname === "/api/reports") return await handleLoyaltyApi(request, env);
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
      const publicStorePage = url.pathname.match(/^\/store\/([^/]+)\/?$/i);
      if ((request.method === "GET" || request.method === "HEAD") && publicStorePage && env.ASSETS) {
        const assetUrl = new URL(request.url);
        assetUrl.pathname = "/store.html";
        assetUrl.searchParams.set("slug", decodeURIComponent(publicStorePage[1]));
        return await env.ASSETS.fetch(new Request(assetUrl.toString(), request));
      }
      if ((request.method === "GET" || request.method === "HEAD") && env.ASSETS) return await env.ASSETS.fetch(request);
      return json({ error: "Not Found" }, 404);
    } catch (error) {
      console.error("COLONY_LOYALTY_API_ERROR", error?.stack || error?.message || String(error));
      return json({ error: "Internal server error" }, 500);
    }
  }
};
