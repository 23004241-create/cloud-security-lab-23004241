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

  // Giải mã URL (xử lý %61dmin -> /admin) và chuẩn hóa đường dẫn
  let decodedPath = url.pathname;
  try {
    decodedPath = decodeURIComponent(decodedPath);
  } catch {
    return new Response("Bad Request", { status: 400 });
  }
  const normalizedPath = decodedPath.toLowerCase().replace(/\/+/g, "/");

  // Chỉ chặn khu vực /admin, các trang khác (trang chủ, CSS, /api/*, /login.html) cho đi tiếp
  if (!normalizedPath.startsWith("/admin")) {
    return context.next();
  }

  const sessionSecret = context.env.SESSION_SECRET;
  const allowedRaw = context.env.ALLOWED_USERS || "";

  const token = getCookie(context.request.headers.get("Cookie"), "cf_lab_session");
  if (!token) {
    return Response.redirect(`${url.origin}/login.html?reason=unauthenticated`, 302);
  }

  const payload = await verifyJwtHS256(token, sessionSecret);
  if (!payload || !payload.username) {
    return Response.redirect(`${url.origin}/login.html?reason=invalid_token`, 302);
  }

  const allowedUsers = allowedRaw
    .split(",")
    .map((u) => u.trim().toLowerCase())
    .filter(Boolean);

  if (!allowedUsers.includes(String(payload.username).toLowerCase())) {
    const html403 = `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8">
  <title>403 Forbidden – Không có quyền truy cập</title>
</head>
<body style="font-family:sans-serif; max-width:600px; margin:60px auto; padding:24px;">
  <h1 style="color:#b91c1c;">403 – Truy cập bị từ chối</h1>
  <p>Tài khoản GitHub <strong>${String(payload.username)}</strong> đã xác thực thành công, nhưng không nằm trong danh sách <code>ALLOWED_USERS</code>.</p>
  <p><a href="/api/logout">Đăng xuất</a> | <a href="/">Quay lại trang chủ</a></p>
  <footer style="margin-top:32px; color:#555; font-size:14px;">Lâm Đinh Thuận – MSSV: 23004241</footer>
</body>
</html>`;
    return new Response(html403, {
      status: 403,
      headers: { "Content-Type": "text/html; charset=utf-8" },
    });
  }

  return context.next();
}
