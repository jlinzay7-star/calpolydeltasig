# Security & Reliability Audit: calpolydeltasig.com

**Date:** August 6, 2026
**Scope:** `index.html`, all three Supabase Edge Functions, `supabase/migrations/001_init.sql`, `scripts/seed-password.js`, `_headers`, `_redirects`, `.github/workflows/keepalive.yml`, `.gitignore`, and full git history.

> **Read this first.** The findings below describe the code as it stood on
> August 6, 2026, before any fixes. Several have since been resolved on the
> `security-fixes-aug2026` branch, so don't treat this as a live bug list.
>
> **Fixed:** H1 (rate limiter now logs durably, keys on an unforgeable address,
> fails open, and has a chapter-wide brake), H2 (same commit), H3 (GSAP call
> sites guarded), M1 (hash validated on load), M2 (index added in migration 002).
> H4 is half done: the GSAP tag now carries an SRI hash, while the Tailwind CDN
> remains an accepted risk because its URL is unversioned.
>
> **Still open:** M3, M4, M5, M6 and every Low finding.
>
> **Password length is a known, accepted risk.** The shared portal password was
> briefly replaced with a five-word passphrase and then deliberately reverted to
> the short one members already knew, to avoid re-communicating a new password to
> ~150 people. `seed-password.js` is back to a 4-character minimum. The "4
> character minimum" caveat under H1 therefore still applies, and the portal's
> defense against guessing rests almost entirely on the rate limiter rather than
> on the password itself. Worth revisiting at the start of a term, when the
> chapter is already circulating information and a rotation costs little.

---

## Summary

The security fundamentals here are genuinely solid, and I want to say that before the list of problems. Row Level Security actually works. I confirmed against the live database that the browser's anon key gets `42501 permission denied` on all three tables. No secret has ever been committed; searching the entire git history for `service_role`, `JWT_SECRET`, and JWT-shaped strings turned up nothing but the anon key, which is safe to ship. CORS is a real allowlist, not a wildcard. The Netlify security headers are all live and correct. There are no `console.log` calls leaking anything. Every one of the 201 images referenced by the page exists on disk.

The problems cluster in two places. First, **the brute-force protection on the shared chapter password does not reliably work**. There are two independent ways past it, and that password is the only thing guarding the portal. Second, **the page has a hard dependency on a third-party CDN with no fallback**, so one bad network moment takes out five of the eight pages and the portal login entirely. Both matter more in September than they did in July.

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 4 |
| Medium | 6 |
| Low | 6 |

Nothing I found is being actively exploited, and no secret needs rotating.

---

## HIGH

### H1: Failed login attempts may never be recorded, so rate limiting silently does nothing
**`supabase/functions/verify-password/index.ts:123`**

```js
supabase.from("auth_attempts").insert({ ip_address: ip, success: ok }).then();
```

The insert is fire-and-forget. It is never awaited, and the comment calls this "non-blocking" deliberately. Two things go wrong.

The Supabase Edge Runtime is free to tear down the isolate as soon as the `Response` is returned. A promise still in flight at that moment is discarded. So on a fast path, which a wrong-password response is because it returns immediately after the bcrypt compare, the row may never reach the database at all. If failures aren't recorded, `recentFailures` is always 0, and the "5 attempts per 15 minutes" limit never triggers for anyone, ever.

Separately, even when the insert does land, the logic is check-then-act with no atomicity. Fire fifty guesses in parallel and all fifty read `recentFailures = 0` before any insert commits, so all fifty are evaluated.

**Impact:** The chapter password is a single short shared secret (`seed-password.js:77` enforces a 4-character minimum). Its entire defense is this rate limiter plus bcrypt's roughly 100ms cost. If the limiter isn't recording, an attacker gets unlimited guesses at roughly 10 per second on one connection, and more in parallel. That is enough to walk a common-password list.

**Fix:** `await` the insert before returning the response. It costs about 20ms on the login path and nothing anywhere else. For the race, the durable fix is moving the count-and-insert into one Postgres function called via RPC so the check and the write are atomic, but awaiting the insert alone closes the much larger hole.

**Verification note:** I did not run a live brute-force test to confirm whether rows are actually being dropped, because a real test means deliberately failing 6 or more logins, which locks that IP out of the portal for 15 minutes if the limiter *is* working. Given school is starting, I judged that not worth doing without asking. You can confirm in ten seconds from the Supabase dashboard: run `select count(*), max(attempted_at) from auth_attempts;` in the SQL editor. If the count is far lower than the number of logins the chapter has actually done, the inserts are being dropped.

---

### H2: The rate limit is keyed on a header the attacker controls
**`supabase/functions/verify-password/index.ts:73-76`**

```js
const ip = req.headers.get("x-forwarded-for")?.split(",")[0].trim() || ...
```

`X-Forwarded-For` is a comma-separated chain, and each proxy *appends* its view of the caller to the end. The entry the platform edge adds is therefore the **last** one; the first is whatever the client sent. Taking `[0]` means an attacker who sets `X-Forwarded-For: <random>` on each request gets attributed to a brand-new IP every single time, and the per-IP counter never climbs above 1.

**Impact:** A complete bypass of the 5-attempt limit, independent of H1. Either problem alone defeats the brute-force protection, and both are present.

**Fix:** Take the last entry of the chain rather than the first, since that is the one added by infrastructure you trust and cannot be forged from outside. Add a global fallback ceiling too, a cap on total failures across all IPs in a window, so that even a perfect spoof runs into a wall.

**Verification note:** Same reasoning as H1. Confirming this empirically requires burning through the limit. The header-ordering behavior is standard, but exactly what Supabase's gateway prepends versus appends should be checked before shipping the fix, and the check is cheap: log the full raw header value on one real login and look at it in the function logs.

---

### H3: If the GSAP CDN doesn't load, five pages go blank and portal login stops working
**`index.html:14`, failure surfaces at `index.html:3141-3168`**

GSAP loads from `cdnjs.cloudflare.com` with no fallback. The entrance-animation block at line 3142 calls `gsap.timeline()` at the top level of the main `<script>`. If `gsap` is undefined, that throws a `ReferenceError`, and because it is a top-level statement in that script block, **every line after it stops executing**.

Everything important lives after it. `renderAllBrothers()` (line 3633), `renderAllLeadership()` (3885), the awards grid (3890), the photo gallery (3963), the pledge-class grid (3980), and the entire portal block (4053 onward) never run. The Brothers, Leadership, Awards and Photos pages render as empty containers. `checkPortalPassword` is never defined, so the portal form's `onsubmit` throws and the Unlock button does nothing at all.

This is not hypothetical. Campus wifi with aggressive filtering, an ad blocker with a broad CDN list, a corporate network, or a genuine cdnjs incident all produce it. The page gives no error. It just looks broken.

**Impact:** The single largest availability risk on the site, and it lands hardest during exactly the traffic surge you're preparing for.

**Fix:** Guard the three GSAP call sites so a missing library degrades to no-animation instead of a dead page. When GSAP loads normally, which is nearly always, the page is byte-for-byte identical. Nothing moves, nothing looks different.

---

### H4: No Subresource Integrity on either third-party script
**`index.html:13-14`**

```html
<script src="https://cdn.tailwindcss.com"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/gsap/3.12.5/gsap.min.js"></script>
```

Neither tag carries an `integrity` attribute, so the browser runs whatever those hosts return. If either CDN is compromised or hijacked, arbitrary JavaScript executes with full access to the page, including reading the portal JWT out of `sessionStorage` and quietly shipping it elsewhere.

**Fix:** GSAP is pinned to an exact version, so it takes an SRI hash cleanly. I computed it:

```html
<script src="https://cdnjs.cloudflare.com/ajax/libs/gsap/3.12.5/gsap.min.js"
        integrity="sha384-g4NTh/Iv5PPU4xPyhEWqPcwtNXOvdaDI8LLnyYfyNZOjKJeYQyjzQ9X5275eBjpt"
        crossorigin="anonymous"></script>
```

Tailwind is the harder half. `cdn.tailwindcss.com` is an unversioned URL whose contents change when Tailwind publishes, so pinning an SRI hash to it would break the site on their next release. The honest options are to accept the risk, or to self-host the CSS, and self-hosting means a build step, which you've ruled out. My recommendation is SRI on GSAP now and accept Tailwind as a known, documented risk.

Worth knowing separately: `cdn.tailwindcss.com` is the Play CDN, which Tailwind explicitly documents as not for production. It compiles your CSS in the browser on every page load. It works, and it is not a security issue, but it is slower than a built stylesheet and that gap widens with traffic. Fixing it properly requires the build step you've excluded, so I'm noting it rather than proposing it.

---

## MEDIUM

### M1: Any unrecognized URL hash renders a completely blank page
**`index.html:4188-4191`**

```js
const initHash = window.location.hash.replace('#', '') || 'home';
if (initHash !== 'home') { showPage(initHash); }
```

There is no validation here. `showPage` strips `.active` from every `.page-content`, then looks for one matching the hash. If nothing matches, nothing is shown and the visitor gets a blank white page below the navbar.

The `popstate` handler at lines 3060-3069 already does this correctly. It checks the hash against a `knownPages` allowlist and bails if it doesn't match. The load path simply never got the same treatment.

Real ways people hit this: `#Portal` with a capital P, a stale `#about` link from before that page was merged (the redirect at line 3011 catches `about`, but only that one), a shared deep link like `#brothers-gamma-tau` from the pledge-class sidebar, or anything a search engine has indexed with a fragment. Additionally, a hash containing a double-quote such as `#a"]` makes the `querySelector` template throw a `DOMException`, which aborts the rest of initialization too.

**Impact:** Visitors following a slightly-wrong link see a blank site and conclude it's down. Traffic is about to jump, and links get shared and mistyped.

**Fix:** Reuse the `knownPages` array that `popstate` already defines. Unknown hash falls back to home, exactly as a fresh visit does.

---

### M2: Every login attempt triggers a full-table scan of the attempt log
**`supabase/migrations/001_init.sql:24-25, 67-78`**

The cleanup trigger fires after every insert into `auth_attempts` and runs:

```sql
DELETE FROM auth_attempts WHERE attempted_at < NOW() - INTERVAL '30 days';
```

The only index is `(ip_address, attempted_at)`. Because its leading column is `ip_address` and this `DELETE` filters on `attempted_at` alone, Postgres cannot use it and sequentially scans the entire table on every single login attempt, successful or not.

**Impact:** Slow-growing latency on the one endpoint about to see the most traffic all year. It's harmless at today's row counts and gets worse monotonically, since the table grows with every login and every failed attempt. It also compounds H1: adding an awaited insert puts this scan directly in the response path.

**Fix:** Add an index on `attempted_at` alone. One line, no behavior change:

```sql
CREATE INDEX IF NOT EXISTS idx_auth_attempts_time ON auth_attempts(attempted_at);
```

---

### M3: Floating dependency version in two Edge Functions
**`verify-password/index.ts:10`, `get-portal-links/index.ts:6`**

```js
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
```

Every other import in the codebase is pinned to an exact version: `std@0.224.0`, `bcrypt@v0.4.1`, `djwt@v3.0.2`. This one resolves to whatever the newest 2.x happens to be *at deploy time*, currently 2.112.2. A regression or breaking change upstream silently rides in on your next unrelated redeploy, and the failure appears disconnected from anything you changed.

**Fix:** Pin it, matching the style of every other import: `@supabase/supabase-js@2.112.2`. Requires redeploying the functions to take effect.

---

### M4: No Content-Security-Policy header
**`_headers`**

The header set that is present is good, and I confirmed all of it live: `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, and HSTS with a one-year max-age. CSP is the one missing piece, and it's the one that limits the damage if anything else on this list is ever abused. It's what stops injected script from talking to a host you didn't approve.

The complication is that this page is built almost entirely from inline `<script>` and `<style>` blocks plus inline handlers (`onclick=`, `onerror=`, `onsubmit=`). A strict CSP is therefore impossible without rewriting the markup, which is out of scope. A meaningfully useful one is still available: keep `'unsafe-inline'`, but lock `script-src` to self plus the two CDNs, lock `connect-src` to self plus your Supabase project, and set `frame-ancestors 'none'`, `base-uri 'self'`, `object-src 'none'`. That blocks script from unapproved origins and blocks exfiltration to arbitrary hosts, which are the two things that actually matter here.

**Fix:** Add the policy, but a wrong CSP is a white-screen outage, so this one should go to a Netlify deploy preview and get clicked through on every page before it reaches production. This is the one change on the list I'd want to verify in a browser rather than reason about.

---

### M5: Portal link data becomes markup and an unchecked href
**`index.html:4093-4109`**

```js
a.href = link.url;
a.innerHTML = `... ${link.label} ... ${link.description} ...`;
```

Label and description are interpolated into `innerHTML`, and `href` accepts any scheme, including `javascript:`.

This is not remotely exploitable today. The `portal_links` table is only writable with the service_role key or through the Supabase dashboard, and anyone holding either already has more access than this would grant them. But it is the one place in the codebase where *database* content becomes *executable markup*, and the intended maintenance workflow is a future webmaster pasting links into that table.

**Fix:** Set label and description with `textContent` instead of interpolating, and reject any URL that isn't `http:` or `https:`. Renders identically for every legitimate link.

---

### M6: Keepalive workflow runs with default token permissions
**`.github/workflows/keepalive.yml:41-44`**

The job declares no `permissions:` block, so `GITHUB_TOKEN` inherits the repository default. On repos created before GitHub changed that default, it is read/write across all scopes. This job needs no repository access whatsoever; it makes one outbound curl.

The rest of the workflow is clean and I want to note that. It uses no third-party actions, so there's no action to pin to a SHA, and the anon key is passed via a header rather than echoed, so nothing sensitive reaches the logs. The `echo "Body: $BODY"` line only ever prints `{"valid":false}`.

**Fix:** Add `permissions: {}` to the job. One line.

---

## LOW

### L1: The `Set-Cookie` on login does nothing
**`verify-password/index.ts:149-150`**

The cookie is set on `kijwqxccuxxavuvhcbfw.supabase.co`, but the page lives on `calpolydeltasig.com`. That makes it a third-party cookie, which current browsers block by default, and nothing in the frontend ever reads it. Authentication runs entirely on the `sessionStorage` token sent as an `Authorization` header. The comment calls it "belt-and-suspenders defense"; in practice it is neither belt nor suspenders. Harmless, but misleading to whoever maintains this next.

### L2: Stale entries in the CORS allowlist
**All three functions, `ALLOWED_ORIGINS`**

`https://calpolydeltasigmapi.netlify.app` is the first entry in all three lists, and it returns 404. That site does not exist. Because the fallback for a disallowed origin is `ALLOWED_ORIGINS[0]`, rejected requests are handed an `Access-Control-Allow-Origin` pointing at a dead domain. Not exploitable, just stale.

`http://localhost:8080` and `http://localhost:3000` are also in the production allowlist. The risk is minimal, since an attacker's page cannot make a victim's browser originate from localhost, but they can go if you don't develop locally against production.

I need you to tell me which Netlify domains are real before I touch this. `calpolydeltasig.netlify.app` does resolve (200).

### L3: Malformed request body returns 500 instead of 400
**`verify-password/index.ts:65`**, confirmed live

`await req.json()` on a non-JSON body throws and falls into the generic catch, producing `{"error":"Server error"}` with a 500. No internals leak, so this isn't a disclosure issue, but it makes genuine server errors indistinguishable from junk traffic in your logs, right when logs matter.

### L4: Unhandled rejection and a silent bounce in portal auto-unlock
**`index.html:4153-4160, 4175-4185`**

`await unlockPortal(token)` in the auto-unlock block isn't wrapped, so a network failure between `verify-session` and `get-portal-links` produces an unhandled promise rejection.

The user-visible half is worse than the console half. When `unlockPortal` gets a non-OK response it calls `lockPortal()`, which drops the token and returns the brother to the password gate **with no message**. So during a Supabase hiccup, a brother types the correct password and simply gets bounced back to the login form with no explanation. Their instinct will be to retype it, burning attempts against a rate limiter they can't see. The error element already exists and is already styled; it just isn't used on this path.

### L5: Five `target="_blank"` links without `rel="noopener"`
The Instagram and Facebook links in the mobile menu and footer, and the Instagram link in the rush-events note. Modern browsers imply `noopener` for `target="_blank"`, so this is hygiene rather than an open hole. The fix is invisible.

### L6: Dead code
`window._pcLightbox = pcImages` (line 3985) is written and never read anywhere. The `tmx/tmy/cmx/cmy` and `entranceDone` variables in both hero blocks (lines 1657-1667 and 1679-1688) are assigned and never used again, left behind when the heroes were made static. Zero functional impact. Worth removing only if you want the file smaller, and I'd leave them alone otherwise.

---

## Confirmed clean

Things I specifically went looking for and did not find:

- **No secrets in the client.** The only credential in `index.html` is the Supabase anon key (line 4064), which is designed to be public and cannot bypass RLS. No service_role key, no password, no JWT secret anywhere in the frontend.
- **No secrets in git history.** `git log -p --all -S` across the full history for `service_role`, `SUPABASE_SERVICE_ROLE_KEY=eyJ`, and JWT-shaped strings returns only the anon key and the `REPLACE_ME` placeholders in `.env.example`. `.env` has never been tracked. `.gitignore` covers `.env`, `.env.*.local`, both `node_modules` paths, `.netlify/`, and `supabase/.temp/`.
- **RLS genuinely works.** I verified live, not by reading the migration: the anon key gets `42501 permission denied` on `portal_links`, `portal_access`, and `auth_attempts`. RLS is enabled on all three with zero policies, and GRANTs go only to `service_role`.
- **CORS is a real allowlist**, not a wildcard. An `OPTIONS` from `https://evil.example.com` gets back an allow-origin the attacker's page can't use.
- **JWT handling is correct.** HS256 with a secret that's length-checked at 32 or more characters, verified through `djwt` (which enforces `exp` and rejects algorithm confusion), 24-hour expiry, and expiry is genuinely enforced server-side on both `verify-session` and `get-portal-links`. `get-portal-links` gates on a valid token before touching the database, confirmed live: it returns 401 with no token.
- **`verify_jwt = false` is correct and intentional** on all three functions, and the reasoning in `config.toml` is accurate. The portal signs its own JWTs with its own secret, so the gateway's check against the project secret would reject legitimate tokens.
- **`bcrypt.compareSync` is correct** and I did not touch it, per your instruction. The comment explaining the Web Worker limitation is accurate.
- **No `console.log` anywhere** in `index.html`. Nothing leaks tokens or errors to the browser console.
- **Error responses are generic.** No stack traces, database errors, or internals reach the client; detail goes to `console.error` server-side where it belongs.
- **All 201 referenced images exist.** No broken image paths.
- **Security headers are live and correct**, verified against the production response rather than just the `_headers` file.
- **The keepalive workflow is healthy**, with successful runs daily through this morning.

---

## Before Phase 2, I need from you

1. **Which Netlify domains are real?** `calpolydeltasigmapi.netlify.app` 404s. I won't guess at or invent origin URLs.
2. **Keep the localhost origins?** Only matters if you develop against the production backend.
3. **Can you redeploy the Edge Functions?** H1, H2, M3, L1, L2 and L3 are all backend changes that need `supabase functions deploy`, which requires your CLI login. I can write them but can't ship them.
4. **The countdown needs a decision, not a fix.** `index.html:2019` targets `2026-09-01T01:00:00Z`. Once that passes it clamps to `00 / 00 / 00 / 00` and sits there permanently. In about three and a half weeks the recruitment page will show a dead all-zero countdown. Every option (hiding it, swapping in a "Rush is here" message, rolling to next year) changes what visitors see, so per your constraints I did not touch it. Tell me which you want.
5. **Confirm brothers can open the portal forms.** Community Service Hours and Reimbursements both require Google sign-in; they return 401 to an anonymous request. Missing an Event is publicly accessible. That's normal if the first two are restricted to Cal Poly accounts, but worth one click to confirm before rush.

---

## Suggested fix order

If you want a recommendation rather than a menu: **H3 and M1 first.** They're pure frontend, they need no redeploy and no information from you, they're the two most likely to actually bite during a traffic spike, and neither changes a single visible pixel when things are working normally.

Then **H1 and H2 together**, since they're the same weakness from two angles and there's no point closing one while the other stands open. Then M2 in the same pass, because awaiting the insert puts that sequential scan directly in the login response path.

Everything else can follow at whatever pace suits you. M4 (CSP) should go last and should go through a deploy preview.
