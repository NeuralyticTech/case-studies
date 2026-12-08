const COOKIE_NAME = "growthos_auth";
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days
const ROBOTS_HEADER = "noindex, nofollow, noarchive, nosnippet, noimageindex";

const encoder = new TextEncoder();

/** Constant-time string comparison via SHA-256 digests. */
async function timingSafeEqual(a, b) {
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(String(a))),
    crypto.subtle.digest("SHA-256", encoder.encode(String(b))),
  ]);
  const bytesA = new Uint8Array(hashA);
  const bytesB = new Uint8Array(hashB);
  let diff = 0;
  for (let i = 0; i < bytesA.length; i++) {
    diff |= bytesA[i] ^ bytesB[i];
  }
  return diff === 0;
}

async function importHmacKey(secret) {
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
}

function toHex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function signSession(exp, secret) {
  const key = await importHmacKey(secret);
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(`v1:${exp}`));
  return `${exp}.${toHex(sig)}`;
}

async function verifySession(token, secret) {
  if (!token || typeof token !== "string") return false;
  const dot = token.indexOf(".");
  if (dot <= 0) return false;
  const expStr = token.slice(0, dot);
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || Date.now() >= exp) return false;
  const expected = await signSession(exp, secret);
  return timingSafeEqual(token, expected);
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

function safeRedirectPath(raw) {
  if (typeof raw !== "string") return "/";
  if (!raw.startsWith("/") || raw.startsWith("//") || raw.startsWith("/__auth")) {
    return "/";
  }
  return raw;
}

function escapeHtml(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll('"', "&quot;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function renderLoginPage({ redirectTo, errorMessage = "" }) {
  const safeRedirect = escapeHtml(safeRedirectPath(redirectTo));
  const errorBlock = errorMessage
    ? `<div class="err" role="alert">${escapeHtml(errorMessage)}</div>`
    : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Protected · Auraya Systems × Pounce — GrowthOS Case Study</title>
<meta name="robots" content="noindex, nofollow, noarchive, nosnippet, noimageindex">
<meta name="googlebot" content="noindex, nofollow, noarchive, nosnippet, noimageindex">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin="">
<link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=IBM+Plex+Sans:wght@400;500&family=IBM+Plex+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
  *{box-sizing:border-box}
  html,body{height:100%;margin:0;background:#1a1a1a;color:#141414;font-family:'IBM Plex Sans',system-ui,sans-serif}
  .wrap{min-height:100%;display:flex;align-items:center;justify-content:center;padding:24px}
  .card{width:100%;max-width:440px;background:#f6f3ec;border:1px solid #141414;padding:32px 32px 28px}
  .mono{font-family:'IBM Plex Mono',ui-monospace,monospace;font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:#6b6760}
  .top{display:flex;justify-content:space-between;align-items:baseline;border-bottom:1px solid #141414;padding-bottom:12px;margin-bottom:24px}
  h1{font-family:'Space Grotesk',sans-serif;font-size:28px;line-height:1.1;font-weight:600;letter-spacing:-.03em;margin:0 0 10px}
  p{margin:0 0 22px;font-size:14px;line-height:1.5;color:#2a2a2a}
  label{display:block;margin-bottom:8px;color:#141414}
  .field{position:relative;display:flex;align-items:stretch}
  input[type="password"],input[type="text"]{
    width:100%;padding:12px 70px 12px 14px;
    border:1px solid #141414;background:#fff;color:#141414;
    font:500 15px/1.2 'IBM Plex Mono',ui-monospace,monospace;
    border-radius:0;outline:none
  }
  input:focus{box-shadow:inset 0 0 0 1px #141414}
  .toggle{
    position:absolute;right:1px;top:1px;bottom:1px;
    border:0;border-left:1px solid #d9d4ca;background:#f0ece4;color:#141414;
    padding:0 12px;cursor:pointer;
    font:500 10px/1 'IBM Plex Mono',monospace;letter-spacing:.08em;text-transform:uppercase
  }
  .toggle:hover{background:#e5dfd3}
  .btn{
    width:100%;margin-top:14px;padding:13px 16px;
    background:#141414;color:#f6f3ec;border:1px solid #141414;
    font:500 12px/1 'IBM Plex Mono',monospace;letter-spacing:.08em;text-transform:uppercase;
    cursor:pointer
  }
  .btn:hover{background:#2a2a2a}
  .err{
    margin-bottom:16px;padding:10px 12px;
    border:1px solid #b24a1a;background:#fdf2ed;color:#8f360e;
    font:500 12px/1.4 'IBM Plex Mono',monospace
  }
  .foot{margin-top:20px;padding-top:12px;border-top:1px solid #d9d4ca;display:flex;justify-content:space-between;font-size:10px}
</style>
</head>
<body>
<main class="wrap">
  <section class="card">
    <header class="top">
      <span class="mono">Case study · 01 / 2027</span>
      <span class="mono">Auraya × GrowthOS</span>
    </header>
    <h1>Private staging link</h1>
    <p>Enter the password to view the Auraya Systems GrowthOS case study.</p>
    ${errorBlock}
    <form method="POST" action="/__auth">
      <input type="hidden" name="redirect" value="${safeRedirect}">
      <label class="mono" for="pw">Password</label>
      <div class="field">
        <input id="pw" name="password" type="password" autocomplete="current-password" required autofocus>
        <button class="toggle" type="button" id="togglePw">Show</button>
      </div>
      <button class="btn" type="submit">Unlock case study</button>
    </form>
    <footer class="foot mono">
      <span>Staging · Noindex</span>
      <span>Protected</span>
    </footer>
  </section>
</main>
<script>
  const pw = document.getElementById("pw");
  const btn = document.getElementById("togglePw");
  btn.addEventListener("click", () => {
    const showing = pw.type === "text";
    pw.type = showing ? "password" : "text";
    btn.textContent = showing ? "Show" : "Hide";
    pw.focus();
  });
</script>
</body>
</html>`;
}

function gateResponse(html, status = 401) {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store, no-cache, must-revalidate",
      "X-Robots-Tag": ROBOTS_HEADER,
    },
  });
}

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const expectedPassword = env?.SITE_PASSWORD || "SeanG2027";
  const signingSecret = env?.AUTH_SECRET || `growthos:${expectedPassword}`;

  // Handle password submission
  if (url.pathname === "/__auth" && request.method === "POST") {
    let formData;
    try {
      formData = await request.formData();
    } catch {
      return gateResponse(
        renderLoginPage({ redirectTo: "/", errorMessage: "Invalid form submission." }),
        400
      );
    }

    const submitted = formData.get("password");
    const redirectTo = safeRedirectPath(formData.get("redirect"));

    if (typeof submitted !== "string" || !(await timingSafeEqual(submitted, expectedPassword))) {
      return gateResponse(
        renderLoginPage({
          redirectTo,
          errorMessage: "Incorrect password. Please try again.",
        }),
        401
      );
    }

    const exp = Date.now() + SESSION_TTL_SECONDS * 1000;
    const token = await signSession(exp, signingSecret);
    const cookieParts = [
      `${COOKIE_NAME}=${encodeURIComponent(token)}`,
      "Path=/",
      `Max-Age=${SESSION_TTL_SECONDS}`,
      "HttpOnly",
      "SameSite=Lax",
    ];
    if (url.protocol === "https:") {
      cookieParts.push("Secure");
    }

    return new Response(null, {
      status: 303,
      headers: {
        Location: redirectTo,
        "Set-Cookie": cookieParts.join("; "),
        "Cache-Control": "no-store",
        "X-Robots-Tag": ROBOTS_HEADER,
      },
    });
  }

  // Allow logout if ever needed
  if (url.pathname === "/__logout") {
    const clearParts = [`${COOKIE_NAME}=`, "Path=/", "Max-Age=0", "HttpOnly", "SameSite=Lax"];
    if (url.protocol === "https:") clearParts.push("Secure");
    return new Response(null, {
      status: 303,
      headers: {
        Location: "/",
        "Set-Cookie": clearParts.join("; "),
        "Cache-Control": "no-store",
        "X-Robots-Tag": ROBOTS_HEADER,
      },
    });
  }

  // Verify existing session cookie
  const cookies = parseCookies(request.headers.get("Cookie"));
  const valid = await verifySession(cookies[COOKIE_NAME], signingSecret);

  if (!valid) {
    const redirectTarget = `${url.pathname}${url.search}`;
    return gateResponse(renderLoginPage({ redirectTo: redirectTarget }), 401);
  }

  const response = await context.next();
  const headers = new Headers(response.headers);
  headers.set("X-Robots-Tag", ROBOTS_HEADER);
  headers.set("Cache-Control", "private, no-store");
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}
