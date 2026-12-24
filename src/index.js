const SESSION_TTL_SECONDS = 60 * 60 * 24 * 30;
const PBKDF2_ITERATIONS = 310000;
const encoder = new TextEncoder();

function json(data, status = 200, origin = "*") {
  return Response.json(data, {
    status,
    headers: {
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Vary": "Origin",
      "Cache-Control": "no-store"
    }
  });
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
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS },
    key,
    256
  );
  return `pbkdf2-sha256$${PBKDF2_ITERATIONS}$${base64url(salt)}$${base64url(new Uint8Array(bits))}`;
}

async function verifyPassword(password, stored) {
  try {
    const [algorithm, iterationsText, saltText, expectedText] = stored.split("$");
    if (algorithm !== "pbkdf2-sha256") return false;
    const iterations = Number(iterationsText);
    if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 1000000) return false;
    const salt = fromBase64url(saltText);
    const expected = fromBase64url(expectedText);
    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );
    const actual = new Uint8Array(await crypto.subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations },
      key,
      256
    ));
    if (actual.length !== expected.length) return false;
    let difference = 0;
    for (let i = 0; i < actual.length; i++) difference |= actual[i] ^ expected[i];
    return difference === 0;
  } catch {
    return false;
  }
}

function normalizeIdentity(value) {
  return String(value ?? "").trim().toLowerCase();
}

function validEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value) && value.length <= 254;
}

function validUsername(value) {
  return /^[a-z0-9._-]{3,30}$/.test(value);
}

function validPhone(value) {
  return /^\+?[0-9]{7,20}$/.test(value);
}

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

async function createSession(env, merchantId) {
  const tokenBytes = crypto.getRandomValues(new Uint8Array(32));
  const token = base64url(tokenBytes);
  const tokenHash = base64url(await sha256(token));
  const now = Math.floor(Date.now() / 1000);
  const expiresAt = now + SESSION_TTL_SECONDS;

  await env.DB.prepare(
    "INSERT INTO auth_sessions (id, merchant_id, token_hash, expires_at) VALUES (?, ?, ?, ?)"
  ).bind(crypto.randomUUID(), merchantId, tokenHash, expiresAt).run();

  return { token, expiresAt };
}

async function getAuthenticatedMerchant(request, env) {
  const authorization = request.headers.get("Authorization") || "";
  const match = authorization.match(/^Bearer\s+([A-Za-z0-9_-]{30,})$/i);
  if (!match) return null;

  const tokenHash = base64url(await sha256(match[1]));
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare(
    `SELECT m.id, m.email, m.username, m.phone, m.status, m.created_at,
            s.id AS session_id, s.expires_at
     FROM auth_sessions s
     JOIN merchants m ON m.id = s.merchant_id
     WHERE s.token_hash = ? AND s.expires_at > ?
     LIMIT 1`
  ).bind(tokenHash, now).first();

  if (!row || row.status === "suspended") return null;
  return { merchant: row, tokenHash };
}

async function handleRegister(request, env) {
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid JSON body" }, 400);

  const email = normalizeIdentity(body.email);
  const username = normalizeIdentity(body.username);
  const phone = String(body.phone ?? "").trim().replace(/[\s()-]/g, "");
  const password = String(body.password ?? "");

  if (!validEmail(email)) return json({ error: "Invalid email address" }, 400);
  if (!validUsername(username)) {
    return json({ error: "Username must be 3-30 characters: letters, numbers, dot, underscore or hyphen" }, 400);
  }
  if (!validPhone(phone)) return json({ error: "Invalid phone number" }, 400);
  if (password.length < 8 || password.length > 128) {
    return json({ error: "Password must be between 8 and 128 characters" }, 400);
  }

  const id = crypto.randomUUID();
  const passwordHash = await hashPassword(password);

  try {
    await env.DB.prepare(
      `INSERT INTO merchants (id, email, username, phone, password_hash, status)
       VALUES (?, ?, ?, ?, ?, 'pending')`
    ).bind(id, email, username, phone, passwordHash).run();
  } catch {
    return json({ error: "Email, username or phone is already registered" }, 409);
  }

  try {
    const session = await createSession(env, id);
    return json({
      message: "Account created. Your account is awaiting activation.",
      token: session.token,
      expires_at: session.expiresAt,
      merchant: { id, email, username, phone, status: "pending" }
    }, 201);
  } catch {
    return json({ error: "Account created, but session creation failed. Please sign in." }, 500);
  }
}

async function handleLogin(request, env) {
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid JSON body" }, 400);

  const identity = normalizeIdentity(body.identity);
  const password = String(body.password ?? "");
  if (!identity || !password || password.length > 128) {
    return json({ error: "Invalid login credentials" }, 400);
  }

  const merchant = await env.DB.prepare(
    `SELECT id, email, username, phone, password_hash, status, created_at
     FROM merchants
     WHERE email = ? OR username = ? OR phone = ?
     LIMIT 1`
  ).bind(identity, identity, identity).first();

  if (!merchant || !(await verifyPassword(password, merchant.password_hash))) {
    return json({ error: "Incorrect login credentials" }, 401);
  }
  if (merchant.status === "suspended") {
    return json({ error: "This account is suspended. Contact the platform administrator." }, 403);
  }

  const session = await createSession(env, merchant.id);
  return json({
    message: "Signed in successfully",
    token: session.token,
    expires_at: session.expiresAt,
    merchant: {
      id: merchant.id,
      email: merchant.email,
      username: merchant.username,
      phone: merchant.phone,
      status: merchant.status,
      created_at: merchant.created_at
    }
  });
}

async function handleMe(request, env) {
  const auth = await getAuthenticatedMerchant(request, env);
  if (!auth) return json({ error: "Unauthenticated or expired session" }, 401);

  const subscription = await env.DB.prepare(
    `SELECT plan, starts_at, expires_at, status
     FROM subscriptions
     WHERE merchant_id = ?
     ORDER BY created_at DESC
     LIMIT 1`
  ).bind(auth.merchant.id).first();

  return json({
    merchant: {
      id: auth.merchant.id,
      email: auth.merchant.email,
      username: auth.merchant.username,
      phone: auth.merchant.phone,
      status: auth.merchant.status,
      created_at: auth.merchant.created_at
    },
    subscription: subscription || null
  });
}

async function handleLogout(request, env) {
  const authorization = request.headers.get("Authorization") || "";
  const match = authorization.match(/^Bearer\s+([A-Za-z0-9_-]{30,})$/i);
  if (match) {
    const tokenHash = base64url(await sha256(match[1]));
    await env.DB.prepare("DELETE FROM auth_sessions WHERE token_hash = ?").bind(tokenHash).run();
  }
  return json({ message: "Signed out" });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Authorization",
          "Access-Control-Max-Age": "86400",
          "Vary": "Origin"
        }
      });
    }

    try {
      if (url.pathname === "/health" && request.method === "GET") {
        const result = await env.DB.prepare("SELECT 1 AS ok").first();
        return json({
          status: "ok",
          service: "colony-loyalty-api",
          database: result?.ok === 1 ? "connected" : "unavailable"
        });
      }

      if (url.pathname === "/api/auth/register" && request.method === "POST") {
        return await handleRegister(request, env);
      }
      if (url.pathname === "/api/auth/login" && request.method === "POST") {
        return await handleLogin(request, env);
      }
      if (url.pathname === "/api/auth/me" && request.method === "GET") {
        return await handleMe(request, env);
      }
      if (url.pathname === "/api/auth/logout" && request.method === "POST") {
        return await handleLogout(request, env);
      }

      return json({ error: "Not Found" }, 404);
    } catch {
      return json({ error: "Internal server error" }, 500);
    }
  }
};
