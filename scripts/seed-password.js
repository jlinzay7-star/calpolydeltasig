#!/usr/bin/env node
// scripts/seed-password.js
// Run LOCALLY only. Hashes the portal password and upserts it into Supabase.
//
// Usage:
//   1. Create a file called .env at the project root with:
//        SUPABASE_URL=https://xxxxx.supabase.co
//        SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOi...
//   2. From the project root, run:
//        cd scripts && npm install && cd ..
//        node scripts/seed-password.js
//   3. You'll be prompted for the portal password. Type it in.
//   4. The script hashes it with bcrypt (cost 12) and stores the hash in Supabase.
//   5. The plaintext password is NEVER logged, saved, or sent anywhere else.
//
// Non-interactive alternative: set PORTAL_PASSWORD in the environment and the
// prompt is skipped. Needed when running over a pipe or from another script,
// where readline prompts don't work. Prefer passing it via a file rather than
// typing it inline, so the password doesn't land in your shell history:
//        PORTAL_PASSWORD="$(cat portal-password.txt)" node scripts/seed-password.js

const fs = require('fs');
const path = require('path');
const readline = require('readline');

// ---- Load .env from project root ----
const envPath = path.resolve(__dirname, '..', '.env');
if (!fs.existsSync(envPath)) {
  console.error('❌ No .env file found at', envPath);
  console.error('   Copy .env.example to .env and fill in your Supabase credentials first.');
  process.exit(1);
}
const env = Object.fromEntries(
  fs.readFileSync(envPath, 'utf8')
    .split('\n')
    .filter(l => l.trim() && !l.trim().startsWith('#'))
    .map(l => {
      const idx = l.indexOf('=');
      return [l.slice(0, idx).trim(), l.slice(idx + 1).trim().replace(/^["']|["']$/g, '')];
    })
);

const SUPABASE_URL = env.SUPABASE_URL;
const SERVICE_ROLE = env.SUPABASE_SERVICE_ROLE_KEY;
if (!SUPABASE_URL || !SERVICE_ROLE) {
  console.error('❌ SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be set in .env');
  process.exit(1);
}

// ---- Ensure deps available ----
let bcrypt;
try {
  bcrypt = require('bcryptjs');
} catch {
  console.error('❌ bcryptjs not installed. Run: cd scripts && npm install');
  process.exit(1);
}

// ---- Prompt for password (hidden input) ----
function prompt(question) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    // Hide input
    const stdin = process.openStdin();
    process.stdin.on('data', () => {});
    rl.question(question, (answer) => { rl.close(); resolve(answer); });
    rl._writeToOutput = (c) => rl.output.write('*');
  });
}

(async () => {
  console.log('\n🔐  DSP Kappa Mu — Portal Password Seed\n');

  // PORTAL_PASSWORD skips the prompt so this can run non-interactively.
  // Confirmation is skipped too: there is nothing to mistype when the value
  // comes from a file or a variable.
  let pw1 = process.env.PORTAL_PASSWORD;
  if (pw1) {
    console.log('Reading password from the PORTAL_PASSWORD environment variable.');
  } else {
    // Simple prompt (plaintext visible) to avoid readline-stealth complexity
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    pw1 = await new Promise(r => rl.question('Enter portal password: ', r));
    const pw2 = await new Promise(r => rl.question('Confirm password:       ', r));
    rl.close();

    if (pw1 !== pw2) { console.error('\n❌ Passwords do not match.'); process.exit(1); }
  }

  // Floor is deliberately low: the chapter reuses one short password that
  // members already know, and rotating it means re-communicating it to ~150
  // people. Length is the main thing that makes guessing expensive, so with it
  // low the defense rests on the rate limiter in verify-password (10 failures
  // per IP per 15 min, plus a chapter-wide brake). Raise this back to 16 the
  // next time the chapter is willing to circulate a new password.
  const MIN_LENGTH = 4;
  if (pw1.length < MIN_LENGTH) {
    console.error(`\n❌ Use at least ${MIN_LENGTH} characters.`);
    process.exit(1);
  }

  const hash = await bcrypt.hash(pw1, 12);

  // Upsert: delete all rows, insert new
  const clearRes = await fetch(`${SUPABASE_URL}/rest/v1/portal_access?id=neq.00000000-0000-0000-0000-000000000000`, {
    method: 'DELETE',
    headers: {
      'apikey': SERVICE_ROLE,
      'Authorization': `Bearer ${SERVICE_ROLE}`,
      'Prefer': 'return=minimal',
    },
  });
  if (!clearRes.ok && clearRes.status !== 404) {
    console.error('\n❌ Failed to clear existing rows:', clearRes.status, await clearRes.text());
    process.exit(1);
  }

  const insertRes = await fetch(`${SUPABASE_URL}/rest/v1/portal_access`, {
    method: 'POST',
    headers: {
      'apikey': SERVICE_ROLE,
      'Authorization': `Bearer ${SERVICE_ROLE}`,
      'Content-Type': 'application/json',
      'Prefer': 'return=minimal',
    },
    body: JSON.stringify({ password_hash: hash, updated_at: new Date().toISOString() }),
  });

  if (!insertRes.ok) {
    console.error('\n❌ Insert failed:', insertRes.status, await insertRes.text());
    process.exit(1);
  }

  console.log('\n✅  Password stored. Brothers can now log in to the portal.');
  console.log('    Hash length:', hash.length, 'chars  (bcrypt cost 12)\n');
})();
