export async function onRequestGet(context) {
  const url = new URL(context.request.url);
  const clientId = context.env.GITHUB_CLIENT_ID;
  const redirectUri = `${url.origin}/api/callback`;

  // 1. Sinh chuỗi state ngẫu nhiên chống Login CSRF
  const stateBytes = new Uint8Array(16);
  crypto.getRandomValues(stateBytes);
  const state = Array.from(stateBytes, (b) => b.toString(16).padStart(2, "0")).join("");

  // 2. Gắn state vào URL chuyển hướng sang GitHub
  const githubAuthUrl = new URL("https://github.com/login/oauth/authorize");
  githubAuthUrl.searchParams.set("client_id", clientId);
  githubAuthUrl.searchParams.set("redirect_uri", redirectUri);
  githubAuthUrl.searchParams.set("scope", "read:user");
  githubAuthUrl.searchParams.set("state", state);

  // 3. Lưu state vào cookie HttpOnly tạm thời (hết hạn sau 5 phút)
  const headers = new Headers();
  headers.set("Location", githubAuthUrl.toString());
  headers.append(
    "Set-Cookie",
    `oauth_state=${state}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=300`
  );

  return new Response(null, { status: 302, headers });
}
