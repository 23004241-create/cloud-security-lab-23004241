export async function onRequestGet(context) {
  const url = new URL(context.request.url);
  const clientId = context.env.GITHUB_CLIENT_ID;
  const redirectUri = `${url.origin}/api/callback`;

  const githubAuthUrl = new URL("https://github.com/login/oauth/authorize");
  githubAuthUrl.searchParams.set("client_id", clientId);
  githubAuthUrl.searchParams.set("redirect_uri", redirectUri);
  githubAuthUrl.searchParams.set("scope", "read:user");

  return Response.redirect(githubAuthUrl.toString(), 302);
}
// trigger redeploy
