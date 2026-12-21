export interface Env {
  DB: D1Database;
  GOOGLE_WEB_CLIENT_ID: string;
}

const SESSION_TTL = 30 * 24 * 3600; // секунды
const PBKDF2_ITERATIONS = 100_000; // максимум, который разрешает Workers
const enc = new TextEncoder();

// ---------- утилиты ----------

const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });

class HttpError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

const now = () => Math.floor(Date.now() / 1000);

const toHex = (buf: ArrayBuffer | Uint8Array) =>
  [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

const fromHex = (hex: string) =>
  Uint8Array.from(hex.match(/../g) ?? [], (h) => parseInt(h, 16));

const b64urlToBytes = (s: string) => {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=");
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
};

const sha256Hex = async (s: string) => toHex(await crypto.subtle.digest("SHA-256", enc.encode(s)));

function timingSafeEqual(a: Uint8Array, b: Uint8Array) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function pbkdf2(password: string, salt: Uint8Array) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS },
      key,
      256,
    ),
  );
}

async function readBody(req: Request): Promise<Record<string, unknown>> {
  try {
    const body = await req.json();
    if (body && typeof body === "object") return body as Record<string, unknown>;
  } catch {
    /* ниже кинем 400 */
  }
  throw new HttpError(400, "Некорректный JSON");
}

const str = (v: unknown) => (typeof v === "string" ? v : "");

// ---------- ограничение попыток ----------

async function throttle(env: Env, key: string, limit: number, windowSec: number) {
  const t = now();
  const row = await env.DB.prepare("SELECT count, reset_at FROM attempts WHERE key = ?")
    .bind(key)
    .first<{ count: number; reset_at: number }>();
  if (!row || row.reset_at <= t) {
    await env.DB.prepare(
      "INSERT INTO attempts (key, count, reset_at) VALUES (?, 1, ?) " +
        "ON CONFLICT(key) DO UPDATE SET count = 1, reset_at = excluded.reset_at",
    )
      .bind(key, t + windowSec)
      .run();
    return;
  }
  if (row.count >= limit) throw new HttpError(429, "Слишком много попыток, попробуй позже");
  await env.DB.prepare("UPDATE attempts SET count = count + 1 WHERE key = ?").bind(key).run();
}

const clearAttempts = (env: Env, key: string) =>
  env.DB.prepare("DELETE FROM attempts WHERE key = ?").bind(key).run();

// ---------- сессии ----------

async function createSession(env: Env, userId: string) {
  const token = toHex(crypto.getRandomValues(new Uint8Array(32)));
  const t = now();
  await env.DB.prepare(
    "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
  )
    .bind(await sha256Hex(token), userId, t, t + SESSION_TTL)
    .run();
  // заодно чистим просроченные
  await env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(t).run();
  return token;
}

type User = { id: string; phone: string | null; email: string | null; name: string | null };

async function authenticate(env: Env, req: Request): Promise<User> {
  const header = req.headers.get("authorization") ?? "";
  const token = header.startsWith("Bearer ") ? header.slice(7).trim() : "";
  if (!token) throw new HttpError(401, "Нет токена");
  const user = await env.DB.prepare(
    "SELECT u.id, u.phone, u.email, u.name FROM sessions s JOIN users u ON u.id = s.user_id " +
      "WHERE s.token_hash = ? AND s.expires_at > ?",
  )
    .bind(await sha256Hex(token), now())
    .first<User>();
  if (!user) throw new HttpError(401, "Сессия недействительна");
  return user;
}

// ---------- номер + пароль ----------

const PHONE_RE = /^\+[1-9]\d{7,14}$/;

function validateCredentials(body: Record<string, unknown>) {
  const phone = str(body.phone).trim();
  const password = str(body.password);
  if (!PHONE_RE.test(phone)) throw new HttpError(400, "Номер в формате +380XXXXXXXXX");
  if (password.length < 8 || password.length > 200) throw new HttpError(400, "Пароль от 8 символов");
  return { phone, password };
}

async function register(env: Env, req: Request) {
  const { phone, password } = validateCredentials(await readBody(req));
  const ip = req.headers.get("cf-connecting-ip") ?? "unknown";
  await throttle(env, `reg:${ip}`, 10, 3600);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await pbkdf2(password, salt);
  const id = crypto.randomUUID();
  try {
    await env.DB.prepare(
      "INSERT INTO users (id, phone, pass_hash, pass_salt, created_at) VALUES (?, ?, ?, ?, ?)",
    )
      .bind(id, phone, toHex(hash), toHex(salt), now())
      .run();
  } catch (e) {
    if (String(e).includes("UNIQUE")) throw new HttpError(409, "Этот номер уже зарегистрирован");
    throw e;
  }
  return json({ token: await createSession(env, id), user: { id, phone, email: null, name: null } }, 201);
}

async function login(env: Env, req: Request) {
  const { phone, password } = validateCredentials(await readBody(req));
  const ip = req.headers.get("cf-connecting-ip") ?? "unknown";
  await throttle(env, `login:${ip}`, 30, 900);
  await throttle(env, `login:${phone}`, 5, 900);

  const row = await env.DB.prepare(
    "SELECT id, phone, email, name, pass_hash, pass_salt FROM users WHERE phone = ?",
  )
    .bind(phone)
    .first<User & { pass_hash: string | null; pass_salt: string | null }>();

  // считаем хэш и для несуществующего номера, чтобы не выдавать его наличие по времени
  const salt = row?.pass_salt ? fromHex(row.pass_salt) : new Uint8Array(16);
  const got = await pbkdf2(password, salt);
  const ok = !!row?.pass_hash && timingSafeEqual(got, fromHex(row.pass_hash));
  if (!row || !ok) throw new HttpError(401, "Неверный номер или пароль");

  await clearAttempts(env, `login:${phone}`);
  return json({
    token: await createSession(env, row.id),
    user: { id: row.id, phone: row.phone, email: row.email, name: row.name },
  });
}

// ---------- Google ----------

type Jwk = JsonWebKey & { kid: string };
let jwksCache: { keys: Jwk[]; expires: number } | null = null;

async function googleKeys(force = false) {
  if (!force && jwksCache && jwksCache.expires > Date.now()) return jwksCache.keys;
  const res = await fetch("https://www.googleapis.com/oauth2/v3/certs");
  if (!res.ok) throw new HttpError(502, "Не удалось получить ключи Google");
  const data = (await res.json()) as { keys: Jwk[] };
  jwksCache = { keys: data.keys, expires: Date.now() + 3600_000 };
  return data.keys;
}

async function verifyGoogleToken(env: Env, idToken: string, rawNonce: string) {
  try {
    return await verifyGoogleTokenUnsafe(env, idToken, rawNonce);
  } catch (e) {
    if (e instanceof HttpError) throw e;
    throw new HttpError(401, "Некорректный токен Google");
  }
}

async function verifyGoogleTokenUnsafe(env: Env, idToken: string, rawNonce: string) {
  const parts = idToken.split(".");
  if (parts.length !== 3) throw new HttpError(401, "Некорректный токен Google");
  const [h, p, s] = parts;
  const header = JSON.parse(new TextDecoder().decode(b64urlToBytes(h))) as { kid: string; alg: string };
  if (header.alg !== "RS256") throw new HttpError(401, "Неподдерживаемый алгоритм");

  let jwk = (await googleKeys()).find((k) => k.kid === header.kid);
  if (!jwk) jwk = (await googleKeys(true)).find((k) => k.kid === header.kid);
  if (!jwk) throw new HttpError(401, "Неизвестный ключ подписи");

  const key = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    key,
    b64urlToBytes(s),
    enc.encode(`${h}.${p}`),
  );
  if (!valid) throw new HttpError(401, "Подпись токена не прошла проверку");

  const c = JSON.parse(new TextDecoder().decode(b64urlToBytes(p))) as {
    iss: string; aud: string; exp: number; sub: string;
    email?: string; email_verified?: boolean | string; name?: string; nonce?: string;
  };
  if (c.iss !== "https://accounts.google.com" && c.iss !== "accounts.google.com")
    throw new HttpError(401, "Неверный издатель токена");
  if (c.aud !== env.GOOGLE_WEB_CLIENT_ID) throw new HttpError(401, "Токен выдан для другого приложения");
  if (c.exp <= now()) throw new HttpError(401, "Токен просрочен");
  // клиент отдаёт Google sha256(nonce), а нам присылает сам nonce
  if (!rawNonce || c.nonce !== (await sha256Hex(rawNonce))) throw new HttpError(401, "Неверный nonce");
  return c;
}

async function googleLogin(env: Env, req: Request) {
  const body = await readBody(req);
  const idToken = str(body.idToken);
  const nonce = str(body.nonce);
  if (!idToken) throw new HttpError(400, "Нет idToken");
  const claims = await verifyGoogleToken(env, idToken, nonce);

  const email = claims.email_verified === true || claims.email_verified === "true" ? claims.email ?? null : null;
  let user = await env.DB.prepare("SELECT id, phone, email, name FROM users WHERE google_sub = ?")
    .bind(claims.sub)
    .first<User>();
  if (!user) {
    const id = crypto.randomUUID();
    await env.DB.prepare(
      "INSERT INTO users (id, google_sub, email, name, created_at) VALUES (?, ?, ?, ?, ?)",
    )
      .bind(id, claims.sub, email, claims.name ?? null, now())
      .run();
    user = { id, phone: null, email, name: claims.name ?? null };
  }
  return json({ token: await createSession(env, user.id), user });
}

// ---------- друзья ----------

const CODE_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 символа, без 0/O и 1/I

async function friendCode(env: Env, userId: string) {
  const code = [...crypto.getRandomValues(new Uint8Array(8))].map((b) => CODE_CHARS[b % 32]).join("");
  await env.DB.prepare("UPDATE users SET code = ? WHERE id = ? AND code IS NULL").bind(code, userId).run();
  const row = await env.DB.prepare("SELECT code FROM users WHERE id = ?").bind(userId).first<{ code: string }>();
  return row!.code;
}

async function listFriends(env: Env, req: Request) {
  const me = (await authenticate(env, req)).id;
  const { results } = await env.DB.prepare(
    "SELECT u.id, u.name, u.phone, u.code, f.accepted, f.to_id FROM friends f " +
      "JOIN users u ON u.id = CASE WHEN f.from_id = ?1 THEN f.to_id ELSE f.from_id END " +
      "WHERE f.from_id = ?1 OR f.to_id = ?1 ORDER BY f.created_at DESC",
  )
    .bind(me)
    .all<{ id: string; name: string | null; phone: string | null; code: string | null; accepted: number; to_id: string }>();
  const view = (r: (typeof results)[number]) => ({ id: r.id, label: r.name || r.phone || r.code || "Без имени" });
  return json({
    code: await friendCode(env, me),
    friends: results.filter((r) => r.accepted).map(view),
    // исходящие не отдаём, чтобы по ним нельзя было проверить, зарегистрирован ли номер
    incoming: results.filter((r) => !r.accepted && r.to_id === me).map(view),
  });
}

async function addFriend(env: Env, req: Request) {
  const me = (await authenticate(env, req)).id;
  const raw = str((await readBody(req)).to).trim();
  const isPhone = raw.startsWith("+");
  const value = isPhone ? "+" + raw.replace(/\D/g, "") : raw.toUpperCase();
  if (isPhone ? !PHONE_RE.test(value) : !/^[A-Z2-9]{8}$/.test(value))
    throw new HttpError(400, "Введите номер с + или код из 8 символов");
  await throttle(env, `friend:${me}`, 20, 3600);

  const target = await env.DB.prepare(`SELECT id FROM users WHERE ${isPhone ? "phone" : "code"} = ?`)
    .bind(value)
    .first<{ id: string }>();
  if (target?.id === me) throw new HttpError(400, "Это вы сами");
  if (target) {
    // встречная заявка сразу принимается
    await env.DB.prepare("UPDATE friends SET accepted = 1 WHERE from_id = ? AND to_id = ?").bind(target.id, me).run();
    await env.DB.prepare("INSERT OR IGNORE INTO friends (from_id, to_id, created_at) VALUES (?, ?, ?)")
      .bind(me, target.id, now())
      .run();
  }
  return json({ ok: true }); // ответ одинаковый, есть такой пользователь или нет
}

async function acceptFriend(env: Env, req: Request) {
  const me = (await authenticate(env, req)).id;
  const id = str((await readBody(req)).id);
  await env.DB.prepare("UPDATE friends SET accepted = 1 WHERE from_id = ? AND to_id = ?").bind(id, me).run();
  return json({ ok: true });
}

async function removeFriend(env: Env, req: Request) {
  const me = (await authenticate(env, req)).id;
  const id = str((await readBody(req)).id);
  await env.DB.prepare("DELETE FROM friends WHERE (from_id = ?1 AND to_id = ?2) OR (from_id = ?2 AND to_id = ?1)")
    .bind(me, id)
    .run();
  return json({ ok: true });
}

// ---------- роутинг ----------

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const { pathname } = new URL(req.url);
    try {
      if (req.method === "GET" && pathname === "/health") return json({ ok: true });
      if (req.method === "POST" && pathname === "/auth/register") return await register(env, req);
      if (req.method === "POST" && pathname === "/auth/login") return await login(env, req);
      if (req.method === "POST" && pathname === "/auth/google") return await googleLogin(env, req);
      if (req.method === "GET" && pathname === "/me") return json({ user: await authenticate(env, req) });
      if (req.method === "POST" && pathname === "/auth/logout") {
        const token = (req.headers.get("authorization") ?? "").replace(/^Bearer\s+/, "");
        if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256Hex(token)).run();
        return json({ ok: true });
      }
      if (req.method === "GET" && pathname === "/friends") return await listFriends(env, req);
      if (req.method === "POST" && pathname === "/friends") return await addFriend(env, req);
      if (req.method === "POST" && pathname === "/friends/accept") return await acceptFriend(env, req);
      if (req.method === "POST" && pathname === "/friends/remove") return await removeFriend(env, req);
      return json({ error: "Не найдено" }, 404);
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message }, e.status);
      console.error(e);
      return json({ error: "Внутренняя ошибка" }, 500);
    }
  },
} satisfies ExportedHandler<Env>;
