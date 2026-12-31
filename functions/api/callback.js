function base64UrlEncode(input) {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : new Uint8Array(input);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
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

async function signJwtHS256(payload, secret) {
  const header = { alg: "HS256", typ: "JWT" };
  const encodedHeader = base64UrlEncode(JSON.stringify(header));
  const encodedPayload = base64UrlEncode(JSON.stringify(payload));
  const data = `${encodedHeader}.${encodedPayload}`;

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data));
  return `${data}.${base64UrlEncode(signature)}`;
}

export async function onRequestGet(context) {
  const url = new URL(context.request.url);
  const code = url.searchParams.get("code");
  const stateFromUrl = url.searchParams.get("state");
  const stateFromCookie = getCookie(context.request.headers.get("Cookie"), "oauth_state");

  // 1. Kiểm tra state chống tấn công Login CSRF
  if (!stateFromUrl || !stateFromCookie || stateFromUrl !== stateFromCookie) {
    return Response.redirect(`${url.origin}/login.html?reason=invalid_state`, 302);
  }

  // 2. Kiểm tra code từ GitHub
  if (!code) {
    return Response.redirect(`${url.origin}/login.html?reason=oauth_cancelled`, 302);
  }

  const clientId = context.env.GITHUB_CLIENT_ID;
  const clientSecret = context.env.GITHUB_CLIENT_SECRET;
  const sessionSecret = context.env.SESSION_SECRET;

  if (!clientId || !clientSecret || !sessionSecret) {
    return Response.redirect(`${url.origin}/login.html?reason=token_failed`, 302);
  }

  // 3. Đổi code lấy access token từ GitHub
  const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify({
      client_id: clientId,
      client_secret: clientSecret,
      code,
      redirect_uri: `${url.origin}/api/callback`,
    }),
  });

  if (!tokenRes.ok) {
    return Response.redirect(`${url.origin}/login.html?reason=token_failed`, 302);
  }

  const tokenData = await tokenRes.json();
  if (!tokenData.access_token) {
    return Response.redirect(`${url.origin}/login.html?reason=token_failed`, 302);
  }

  // 4. Hỏi GitHub API để lấy username
  const userRes = await fetch("https://api.github.com/user", {
    headers: {
      Authorization: `Bearer ${tokenData.access_token}`,
      "User-Agent": "Cloud-Security-Lab-2-23004241",
      Accept: "application/json",
    },
  });

  if (!userRes.ok) {
    return Response.redirect(`${url.origin}/login.html?reason=token_failed`, 302);
  }

  const userData = await userRes.json();
  const username = userData.login;

  const now = Math.floor(Date.now() / 1000);
  const payload = {
    username,
    provider: "github",
    iat: now,
    exp: now + 15, // tạm hạ xuống 15 giây để thí nghiệm Nhiệm vụ 14
  };

  const jwt = await signJwtHS256(payload, sessionSecret);

  // 5. Gắn cookie phiên mới và xóa cookie tạm oauth_state
  const headers = new Headers();
  headers.set("Location", `${url.origin}/admin/`);
  headers.append(
    "Set-Cookie",
    `cf_lab_session=${jwt}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=15`
  );
  headers.append(
    "Set-Cookie",
    "oauth_state=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"
  );

  return new Response(null, { status: 302, headers });
}
