// Supabase Edge Function — verify-password
// Runs on Deno. Called by the frontend when a brother enters the portal password.
// Responsibilities:
//   1. Rate-limit per IP — see PER_IP_FAILURE_LIMIT. Fails OPEN: an
//      unresolvable address skips the check rather than sharing a bucket.
//   2. Slow down (do NOT block) once chapter-wide failures spike — see GLOBAL_FAILURE_LIMIT
//   3. Compare submitted password against the bcrypt hash in portal_access
//   4. Log the attempt (success or failure) — awaited, never fire-and-forget
//   5. On success, return a signed JWT (24-hour expiry) + httpOnly cookie

import { serve } from "https://deno.land/std@0.224.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import * as bcrypt from "https://deno.land/x/bcrypt@v0.4.1/mod.ts";
import { create, getNumericDate } from "https://deno.land/x/djwt@v3.0.2/mod.ts";

const ALLOWED_ORIGINS = [
  "https://calpolydeltasigmapi.netlify.app",
  "https://calpolydeltasig.netlify.app",
  "https://calpolydeltasig.com",
  "https://www.calpolydeltasig.com",
  // Local dev
  "http://localhost:8080",
  "http://localhost:3000",
];

function corsHeaders(origin: string | null) {
  const allow = origin && ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0];
  return {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    "Access-Control-Allow-Credentials": "true",
    "Vary": "Origin",
  };
}

// ---- Per-IP failure limit ----
// Sized against real traffic, which is small: ~150 members logging in a handful
// of times per semester, so low tens of logins per day at absolute peak.
// Legitimate failures are rarer still, because someone who forgets the shared
// password asks a brother after two or three tries rather than grinding.
//
// 10 failures per 15 minutes leaves room for several members behind the same
// campus NAT each mistyping twice in the same window, which already exceeds
// anything this traffic volume can realistically produce. It caps a single
// address at ~960 guesses a day, against several thousand per 15 minutes if
// unlimited.
const PER_IP_FAILURE_LIMIT = 10;

// ---- Chapter-wide failure brake ----
// The per-IP limit above is defeated by an attacker who rotates source IPs, so
// we also watch total failures across everyone. This deliberately does NOT block:
// a hard chapter-wide lockout during rush week would be worse than the attack.
// It only makes each wrong guess slow, which costs an attacker far more than it
// costs a brother who fat-fingered the password once.
//
// 30 per 15 minutes sits an order of magnitude above any legitimate burst this
// chapter produces. At low tens of logins per day, a normal 15-minute window
// holds zero or one failure; even the whole chapter logging in at once after an
// announcement, with a fifth of them mistyping, only reaches about 30.
//
// Tripping it on a genuinely busy day costs nothing: correct passwords are never
// delayed, and the penalty lands only on guesses that were already wrong.
const GLOBAL_FAILURE_LIMIT = 30;
const GLOBAL_FAILURE_DELAY_MS = 2000;

// ---- Client IP resolution ----
// This is the rate-limit key, so it MUST NOT be forgeable by the caller.
//
// x-forwarded-for is a chain and each proxy APPENDS its view of the caller, so
// the entries the caller invented sit at the FRONT and the trustworthy one is
// added later by infrastructure. Reading [0] — as this function used to — let
// anyone mint a fresh identity per request and skip the limit entirely.
//
// We therefore scan from the END. We also skip private/loopback addresses,
// because internal hops between the edge and this isolate can append their own
// RFC1918 addresses.
//
// Returns the last publicly-routable address in the chain — the one the edge
// observed the connection coming from — or null if there isn't one. Null means
// "don't rate-limit per IP for this request" rather than any shared placeholder
// key: bucketing unrelated callers together would let a handful of bad guesses
// lock out the entire chapter. See the fail-open branch in the handler.
//
// Note this is not a hole an attacker can steer into. Producing null requires
// the chain to contain no public address, and the edge always appends the real
// connecting address, so a caller cannot suppress it by sending private values.
function isPrivateAddress(ip: string): boolean {
  if (ip.includes(":")) {
    // IPv6: loopback, link-local (fe80::/10), unique-local (fc00::/7).
    const v6 = ip.toLowerCase();
    return v6 === "::1" || v6.startsWith("fe8") || v6.startsWith("fe9") ||
      v6.startsWith("fea") || v6.startsWith("feb") ||
      v6.startsWith("fc") || v6.startsWith("fd");
  }
  const o = ip.split(".").map(Number);
  if (o.length !== 4 || o.some((n) => Number.isNaN(n))) return true; // malformed → don't trust
  if (o[0] === 10 || o[0] === 127) return true;
  if (o[0] === 192 && o[1] === 168) return true;
  if (o[0] === 172 && o[1] >= 16 && o[1] <= 31) return true;
  if (o[0] === 169 && o[1] === 254) return true;
  return false;
}

function clientIp(req: Request): string | null {
  const chain = (req.headers.get("x-forwarded-for") || "")
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  for (let i = chain.length - 1; i >= 0; i--) {
    if (!isPrivateAddress(chain[i])) return chain[i];
  }
  // Fallback, only reached if x-forwarded-for is absent or entirely private.
  const cf = req.headers.get("cf-connecting-ip")?.trim();
  if (cf && !isPrivateAddress(cf)) return cf;
  return null;
}

async function getJwtKey(): Promise<CryptoKey> {
  const secret = Deno.env.get("JWT_SECRET");
  if (!secret || secret.length < 32) {
    throw new Error("JWT_SECRET env var must be set and at least 32 chars");
  }
  return await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

serve(async (req) => {
  const origin = req.headers.get("origin");
  const headers = corsHeaders(origin);

  if (req.method === "OPTIONS") {
    return new Response("ok", { headers });
  }

  if (req.method !== "POST") {
    return new Response(JSON.stringify({ error: "Method not allowed" }), {
      status: 405,
      headers: { ...headers, "content-type": "application/json" },
    });
  }

  try {
    const { password } = await req.json();
    if (typeof password !== "string" || password.length === 0 || password.length > 200) {
      return new Response(JSON.stringify({ error: "Invalid request" }), {
        status: 400,
        headers: { ...headers, "content-type": "application/json" },
      });
    }

    const ip = clientIp(req);

    const supabase = createClient(
      Deno.env.get("SUPABASE_URL")!,
      Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
    );

    // ---- Rate limit: failed attempts per IP per 15 min ----
    // Fails OPEN. If we could not resolve a public address we skip this check
    // entirely rather than bucketing the request under a shared placeholder,
    // because a shared bucket means a handful of bad guesses from anywhere locks
    // out every brother. The chapter-wide brake below still covers the aggregate.
    const fifteenMinAgo = new Date(Date.now() - 15 * 60 * 1000).toISOString();
    if (ip) {
      const { count: recentFailures } = await supabase
        .from("auth_attempts")
        .select("id", { count: "exact", head: true })
        .eq("ip_address", ip)
        .eq("success", false)
        .gt("attempted_at", fifteenMinAgo);

      if ((recentFailures ?? 0) >= PER_IP_FAILURE_LIMIT) {
        return new Response(
          JSON.stringify({ error: "Too many attempts. Try again in 15 minutes." }),
          { status: 429, headers: { ...headers, "content-type": "application/json" } },
        );
      }
    } else {
      // Should never fire in normal operation. If it shows up in the logs, the
      // headers below say why, and the per-IP limit is off until it's fixed.
      console.warn(
        "per-IP rate limit SKIPPED: no public client address resolved",
        JSON.stringify({
          "x-forwarded-for": req.headers.get("x-forwarded-for"),
          "cf-connecting-ip": req.headers.get("cf-connecting-ip"),
          "x-real-ip": req.headers.get("x-real-ip"),
        }),
      );
    }

    // ---- Chapter-wide brake: slow wrong guesses down, never block ----
    const { count: globalFailures } = await supabase
      .from("auth_attempts")
      .select("id", { count: "exact", head: true })
      .eq("success", false)
      .gt("attempted_at", fifteenMinAgo);
    const underAttack = (globalFailures ?? 0) >= GLOBAL_FAILURE_LIMIT;

    // ---- Load stored hash ----
    const { data: access, error: accessErr } = await supabase
      .from("portal_access")
      .select("password_hash")
      .order("updated_at", { ascending: false })
      .limit(1)
      .single();

    if (accessErr || !access) {
      console.error("portal_access read failed", accessErr);
      return new Response(JSON.stringify({ error: "Server misconfigured" }), {
        status: 500,
        headers: { ...headers, "content-type": "application/json" },
      });
    }

    // ---- Compare ----
    // NOTE: use compareSync, NOT compare. The async compare() in deno.land/x/bcrypt@0.4.1
    // tries to spawn a Web Worker, which is not available in Supabase Edge Runtime
    // (throws "Worker is not defined"). compareSync runs in-line — fine for our load
    // (one comparison per login attempt at cost 12 ≈ 100ms blocking).
    const ok = bcrypt.compareSync(password, access.password_hash);

    // Record the attempt BEFORE responding. This used to be fire-and-forget
    // (`.insert(...).then()`), which the Edge Runtime is free to discard when it
    // tears down the isolate after the response — meaning failed attempts were
    // never recorded and the per-IP limit above never fired for anyone. The
    // extra round-trip is the price of the limiter actually working.
    // "unknown" only ever lands here when the address was unresolvable. It can
    // never collide with a real key, so the per-IP query above stays accurate
    // while the row still counts toward the chapter-wide total.
    const { error: logErr } = await supabase
      .from("auth_attempts")
      .insert({ ip_address: ip ?? "unknown", success: ok });
    if (logErr) console.error("auth_attempts insert failed", logErr);

    if (!ok) {
      // Only wrong guesses pay the brake, so a brother with the right password
      // still gets in at full speed while an attack is in progress.
      if (underAttack) {
        await new Promise((r) => setTimeout(r, GLOBAL_FAILURE_DELAY_MS));
      }
      return new Response(JSON.stringify({ error: "Incorrect password" }), {
        status: 401,
        headers: { ...headers, "content-type": "application/json" },
      });
    }

    // ---- Issue JWT ----
    const key = await getJwtKey();
    const token = await create(
      { alg: "HS256", typ: "JWT" },
      {
        sub: "portal",
        exp: getNumericDate(24 * 60 * 60), // 24 hours
        iat: getNumericDate(0),
      },
      key,
    );

    return new Response(JSON.stringify({ token, expiresIn: 24 * 60 * 60 }), {
      status: 200,
      headers: {
        ...headers,
        "content-type": "application/json",
        // Also set a Secure, SameSite=Strict cookie as a belt-and-suspenders defense.
        "Set-Cookie": `dsp_portal=${token}; Path=/; Max-Age=${24 * 60 * 60}; SameSite=Strict; Secure; HttpOnly`,
      },
    });
  } catch (e) {
    console.error(e);
    return new Response(JSON.stringify({ error: "Server error" }), {
      status: 500,
      headers: { ...headers, "content-type": "application/json" },
    });
  }
});
