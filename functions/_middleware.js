const SECURITY_HEADERS = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
  "Content-Security-Policy":
    "default-src 'self'; style-src 'self' https://fonts.googleapis.com https://cdnjs.cloudflare.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https://github.githubassets.com; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
  "Cache-Control": "no-store, no-cache, must-revalidate, private",
  Pragma: "no-cache",
};

function withSecurityHeaders(response) {
  const newHeaders = new Headers(response.headers);
  for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
    newHeaders.set(key, value);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: newHeaders,
  });
}

function redirectWithHeaders(location, status = 302) {
  return withSecurityHeaders(
    new Response(null, {
      status,
      headers: { Location: location },
    })
  );
}

function forbiddenResponse(username, message) {
  const html403 = `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8">
  <title>403 Forbidden – Không có quyền truy cập</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <main class="card">
    <h1>403 – Truy cập bị từ chối</h1>
    <p>Tài khoản GitHub <strong>${String(username)}</strong>: ${message}</p>
    <p><a href="/admin/">Quay lại /admin/</a> | <a href="/api/logout">Đăng xuất</a> | <a href="/">Trang chủ</a></p>
    <footer>Lâm Đinh Thuận – MSSV: 23004241</footer>
  </main>
</body>
</html>`;
  return withSecurityHeaders(
    new Response(html403, {
      status: 403,
      headers: { "Content-Type": "text/html; charset=utf-8" },
    })
  );
}

function base64UrlDecode(str) {
  const base64 = str.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function getCookie(cookieHeader, name) {
  if (!cookieHeader) return null;
  const parts = cookieHeader.split(";");
  for (const part of parts) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
}

async function verifyJwtHS256(token, secret) {
  if (!token || !secret) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;

  const [encodedHeader, encodedPayload, encodedSig] = parts;
  const data = `${encodedHeader}.${encodedPayload}`;

  try {
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const sigBytes = base64UrlDecode(encodedSig);
    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      sigBytes,
      new TextEncoder().encode(data)
    );
    if (!valid) return null;

    const payloadJson = new TextDecoder().decode(base64UrlDecode(encodedPayload));
    const payload = JSON.parse(payloadJson);

    const now = Math.floor(Date.now() / 1000);
    if (!payload.exp || payload.exp < now) return null;

    return payload;
  } catch {
    return null;
  }
}

export async function onRequest(context) {
  const url = new URL(context.request.url);

  let decodedPath = url.pathname;
  try {
    decodedPath = decodeURIComponent(decodedPath);
  } catch {
    return withSecurityHeaders(new Response("Bad Request", { status: 400 }));
  }
  const normalizedPath = decodedPath.toLowerCase().replace(/\/+/g, "/");

  if (!normalizedPath.startsWith("/admin")) {
    return context.next();
  }

  const sessionSecret = context.env.SESSION_SECRET;
  const allowedRaw = context.env.ALLOWED_USERS || "";
  const adminRaw = context.env.ADMIN_USERS || "";
  const allowedCountryRaw = context.env.ALLOWED_COUNTRY || "";

  const token = getCookie(context.request.headers.get("Cookie"), "cf_lab_session");
  if (!token) {
    return redirectWithHeaders(`${url.origin}/login.html?reason=unauthenticated`, 302);
  }

  const payload = await verifyJwtHS256(token, sessionSecret);
  if (!payload || !payload.username) {
    return redirectWithHeaders(`${url.origin}/login.html?reason=invalid_token`, 302);
  }

  const currentUser = String(payload.username).toLowerCase();

  const allowedUsers = allowedRaw
    .split(",")
    .map((u) => u.trim().toLowerCase())
    .filter(Boolean);

  if (!allowedUsers.includes(currentUser)) {
    return forbiddenResponse(
      payload.username,
      "Bạn không nằm trong danh sách <code>ALLOWED_USERS</code>."
    );
  }

  // Kiểm tra điều kiện ngữ cảnh: Quốc gia truy cập (ALLOWED_COUNTRY)
  const country = context.request.cf && context.request.cf.country
    ? String(context.request.cf.country).toUpperCase()
    : "";

  const allowedCountries = allowedCountryRaw
    .split(",")
    .map((c) => c.trim().toUpperCase())
    .filter(Boolean);

  if (!country || !allowedCountries.includes(country)) {
    return forbiddenResponse(
      payload.username,
      "Truy cập bị từ chối do điều kiện vị trí/quốc gia không được phép."
    );
  }

  // Kiểm tra vai trò Quản trị (RBAC) cho khu vực /admin/quan-tri
  if (normalizedPath.startsWith("/admin/quan-tri")) {
    const adminUsers = adminRaw
      .split(",")
      .map((u) => u.trim().toLowerCase())
      .filter(Boolean);

    if (!adminUsers.includes(currentUser)) {
      return forbiddenResponse(
        payload.username,
        "Bạn chỉ có quyền Thành viên, không có vai trò Quản trị (<code>ADMIN_USERS</code>)."
      );
    }
  }

  const response = await context.next();
  return withSecurityHeaders(response);
}
