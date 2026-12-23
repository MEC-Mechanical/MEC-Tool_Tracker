// MEC Tool Tracker: team management (admins only).
//
// Deploy in the Supabase dashboard: Edge Functions > Deploy a new function >
// Via Editor, name it exactly "admin-users", paste this whole file, Deploy.
//
// Secrets (Edge Functions > Secrets):
//   SITE_URL          https://tools.mecmechanical.ca
//   MS_TENANT_ID      Microsoft 365 "Directory (tenant) ID"
//   MS_CLIENT_ID      Microsoft 365 "Application (client) ID"
//   MS_CERT           the certificate (tool-tracker-cert.txt), one line
//   MS_CERT_KEY       its private key (tool-tracker-key.txt), one line
//   MAIL_FROM         tools@mecmechanical.ca
// (MS_CLIENT_SECRET can be used instead of the two MS_CERT values in tenants
//  that allow client secrets.)
// Without the MS_* secrets the function still works: it hands the admin the
// invite link to copy and send by text instead of emailing it.

import { createClient } from "npm:@supabase/supabase-js@2";

const SITE_URL = (Deno.env.get("SITE_URL") || "https://tools.mecmechanical.ca").replace(/\/+$/, "");
const ALLOWED_ORIGINS = [SITE_URL, "https://mec-mechanical.github.io"];
const ROLES = ["admin", "employee"];
const FOREVER = "876000h"; // ~100 years: how Supabase "bans" (blocks) a login

function corsHeaders(req: Request) {
  const origin = req.headers.get("Origin") || "";
  return {
    "Access-Control-Allow-Origin": ALLOWED_ORIGINS.includes(origin) ? origin : SITE_URL,
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Vary": "Origin",
  };
}

function escapeHtml(s: string) {
  return String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!)
  );
}

class HttpError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

const admin = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
  { auth: { persistSession: false, autoRefreshToken: false } },
);

async function findAuthUserByEmail(email: string) {
  for (let page = 1; page < 50; page++) {
    const { data, error } = await admin.auth.admin.listUsers({ page, perPage: 1000 });
    if (error) throw error;
    const hit = data.users.find((u) => (u.email || "").toLowerCase() === email);
    if (hit) return hit;
    if (data.users.length < 1000) return null;
  }
  return null;
}

// Builds a link to the tracker itself (not to Supabase). The page only uses the
// one-time code when the person presses "Set password", so email link scanners
// (like Microsoft Defender Safe Links) can't use it up by "clicking" it first.
async function makeLink(email: string, fullName: string) {
  const inv = await admin.auth.admin.generateLink({
    type: "invite",
    email,
    options: { data: { full_name: fullName }, redirectTo: SITE_URL },
  });
  if (!inv.error) {
    return { userId: inv.data.user.id, url: `${SITE_URL}/?invite=${inv.data.properties.hashed_token}`, kind: "invite" };
  }
  // Already has a login (e.g. created in the dashboard): send a set-password link.
  const rec = await admin.auth.admin.generateLink({ type: "recovery", email });
  if (rec.error) throw new HttpError(400, inv.error.message);
  return { userId: rec.data.user.id, url: `${SITE_URL}/?reset=${rec.data.properties.hashed_token}`, kind: "reset" };
}

// Certificate sign-in for Microsoft (used when the tenant blocks client secrets).
// MS_CERT / MS_CERT_KEY may be PEM text or the base64 inside it, on one line.
function pemToDer(text: string) {
  const b64 = text.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}
function b64url(bytes: Uint8Array | string) {
  const bin = typeof bytes === "string"
    ? unescape(encodeURIComponent(bytes))
    : Array.from(bytes, (b) => String.fromCharCode(b)).join("");
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function certAssertion(aud: string, clientId: string, certText: string, keyText: string) {
  const certDer = pemToDer(certText);
  const sha256 = new Uint8Array(await crypto.subtle.digest("SHA-256", certDer));
  const sha1 = new Uint8Array(await crypto.subtle.digest("SHA-1", certDer));
  const key = await crypto.subtle.importKey(
    "pkcs8", pemToDer(keyText), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"],
  );
  const now = Math.floor(Date.now() / 1000);
  const head = b64url(JSON.stringify({ alg: "RS256", typ: "JWT", x5t: b64url(sha1), "x5t#S256": b64url(sha256) }));
  const body = b64url(JSON.stringify({
    aud, iss: clientId, sub: clientId, jti: crypto.randomUUID(), nbf: now - 60, exp: now + 600,
  }));
  const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(`${head}.${body}`)));
  return `${head}.${body}.${b64url(sig)}`;
}

async function sendMail(to: string, subject: string, html: string) {
  const tenant = Deno.env.get("MS_TENANT_ID");
  const clientId = Deno.env.get("MS_CLIENT_ID");
  const secret = Deno.env.get("MS_CLIENT_SECRET");
  const cert = Deno.env.get("MS_CERT");
  const certKey = Deno.env.get("MS_CERT_KEY");
  const from = Deno.env.get("MAIL_FROM");
  if (!tenant || !clientId || !from || !(secret || (cert && certKey))) {
    throw new Error("Email sending isn't set up yet.");
  }

  const tokenUrl = `https://login.microsoftonline.com/${encodeURIComponent(tenant)}/oauth2/v2.0/token`;
  const form: Record<string, string> = {
    client_id: clientId,
    scope: "https://graph.microsoft.com/.default",
    grant_type: "client_credentials",
  };
  if (cert && certKey) {
    form.client_assertion_type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    form.client_assertion = await certAssertion(tokenUrl, clientId, cert, certKey);
  } else {
    form.client_secret = secret!;
  }
  const tokRes = await fetch(tokenUrl, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(form),
  });
  const tok = await tokRes.json().catch(() => ({}));
  if (!tokRes.ok || !tok.access_token) {
    throw new Error("Microsoft sign-in failed: " + (tok.error_description || tok.error || tokRes.status));
  }
  const res = await fetch(`https://graph.microsoft.com/v1.0/users/${encodeURIComponent(from)}/sendMail`, {
    method: "POST",
    headers: { "Authorization": `Bearer ${tok.access_token}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      message: {
        subject,
        body: { contentType: "HTML", content: html },
        toRecipients: [{ emailAddress: { address: to } }],
      },
      saveToSentItems: true,
    }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error("Microsoft couldn't send the email: " + (err?.error?.message || res.status));
  }
}

function emailHtml(name: string, url: string, kind: string) {
  const first = escapeHtml((name || "").split(" ")[0] || "there");
  const intro = kind === "invite"
    ? "You've been invited to the MEC Mechanical Tool &amp; Equipment Tracker."
    : "Here's your link to set a new password for the MEC Mechanical Tool &amp; Equipment Tracker.";
  return `<div style="font-family:Arial,Helvetica,sans-serif;font-size:15px;color:#1d2433;line-height:1.5;max-width:520px">
    <p>Hi ${first},</p>
    <p>${intro}</p>
    <p>Tap the button, choose a password, and you're in. On your phone, you'll stay signed in, so after this you can just scan tool labels.</p>
    <p style="margin:26px 0"><a href="${escapeHtml(url)}" style="background:#1d3b6e;color:#fff;text-decoration:none;padding:12px 22px;border-radius:6px;font-weight:bold;display:inline-block">Set my password</a></p>
    <p style="font-size:13px;color:#5b6478">This link works once and expires in 24 hours. If it has expired, ask an admin to send a new one.</p>
  </div>`;
}

async function sendLink(email: string, name: string, url: string, kind: string) {
  const subject = kind === "invite" ? "Your invitation to the MEC Tool Tracker" : "Set your MEC Tool Tracker password";
  try {
    await sendMail(email, subject, emailHtml(name, url, kind));
    return { emailed: true };
  } catch (e) {
    // Fall back: the admin gets the link to copy and send another way.
    return { emailed: false, link: url, emailError: String((e as Error).message || e) };
  }
}

async function handle(req: Request, body: any) {
  const jwt = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  const { data: { user }, error } = await admin.auth.getUser(jwt);
  if (error || !user) throw new HttpError(401, "Please sign in again.");
  const { data: me } = await admin.from("profiles").select("*").eq("id", user.id).maybeSingle();
  if (!me || !me.active || me.role !== "admin") throw new HttpError(403, "Only admins can manage the team.");

  const action = body?.action;

  if (action === "list") {
    const { data: profiles, error: pErr } = await admin.from("profiles").select("*").order("full_name");
    if (pErr) throw pErr;
    const seen: Record<string, string | null> = {};
    for (let page = 1; page < 50; page++) {
      const { data, error: lErr } = await admin.auth.admin.listUsers({ page, perPage: 1000 });
      if (lErr) throw lErr;
      data.users.forEach((u) => { seen[u.id] = u.last_sign_in_at || null; });
      if (data.users.length < 1000) break;
    }
    return { users: (profiles || []).map((p) => ({ ...p, last_sign_in_at: seen[p.id] ?? null })) };
  }

  if (action === "invite") {
    const email = String(body.email || "").trim().toLowerCase();
    const fullName = String(body.full_name || "").trim().slice(0, 80);
    const role = ROLES.includes(body.role) ? body.role : "employee";
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new HttpError(400, "That email address doesn't look right.");
    if (!fullName) throw new HttpError(400, "Enter the person's name.");
    const { data: existing } = await admin.from("profiles").select("id").eq("email", email).maybeSingle();
    if (existing) throw new HttpError(400, "That person is already on the team. Use \"Send new link\" instead.");

    const link = await makeLink(email, fullName);
    const { error: upErr } = await admin.from("profiles").upsert({
      id: link.userId, email, full_name: fullName, role, active: true,
    });
    if (upErr) throw upErr;
    return { ok: true, ...(await sendLink(email, fullName, link.url, link.kind)) };
  }

  // The remaining actions act on an existing team member.
  const targetId = String(body?.user_id || "");
  const { data: target } = await admin.from("profiles").select("*").eq("id", targetId).maybeSingle();
  if (!target) throw new HttpError(404, "That person wasn't found.");

  if (action === "resend") {
    if (!target.active) throw new HttpError(400, "Reactivate this person first.");
    const rec = await admin.auth.admin.generateLink({ type: "recovery", email: target.email });
    if (rec.error) throw new HttpError(400, rec.error.message);
    const url = `${SITE_URL}/?reset=${rec.data.properties.hashed_token}`;
    const kind = (await findAuthUserByEmail(target.email))?.last_sign_in_at ? "reset" : "invite";
    return { ok: true, ...(await sendLink(target.email, target.full_name, url, kind)) };
  }

  if (target.id === user.id) throw new HttpError(400, "You can't change your own access. Ask another admin.");

  if (action === "set_active") {
    const active = !!body.active;
    const { error: bErr } = await admin.auth.admin.updateUserById(target.id, { ban_duration: active ? "none" : FOREVER });
    if (bErr) throw bErr;
    const { error: uErr } = await admin.from("profiles").update({ active }).eq("id", target.id);
    if (uErr) throw uErr;
    return { ok: true };
  }

  if (action === "set_role") {
    if (!ROLES.includes(body.role)) throw new HttpError(400, "Unknown role.");
    const { error: uErr } = await admin.from("profiles").update({ role: body.role }).eq("id", target.id);
    if (uErr) throw uErr;
    return { ok: true };
  }

  throw new HttpError(400, "Unknown action.");
}

Deno.serve(async (req) => {
  const cors = corsHeaders(req);
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  const reply = (status: number, data: unknown) =>
    new Response(JSON.stringify(data), { status, headers: { ...cors, "Content-Type": "application/json" } });
  try {
    const body = await req.json().catch(() => ({}));
    return reply(200, await handle(req, body));
  } catch (e) {
    const status = e instanceof HttpError ? e.status : 500;
    return reply(status, { error: String((e as Error).message || e) });
  }
});
