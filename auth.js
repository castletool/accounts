// Sign in with Castle (third-party apps API, browser kind). Exposes window.CT.
// https://docs.castle.xyz/docs/third-party-apps
(() => {
  const APP_ID = "APP_ID_HERE";
  const SCOPES = ["read"];
  const API = "https://api.castle.xyz/graphql";
  const KEY = "castletool.castle";
  const PENDING = "castletool.signin";

  const read = () => { try { return localStorage.getItem(KEY); } catch { return null; } };
  const write = (t) => { try { t ? localStorage.setItem(KEY, t) : localStorage.removeItem(KEY); } catch {} };

  // Raw request. token=null means signed out (no X-Auth-Token header).
  async function request(query, variables = {}, token = read()) {
    const headers = { "Content-Type": "application/json" };
    if (token) headers["X-Auth-Token"] = token;
    const res = await fetch(API, {
      method: "POST", headers, body: JSON.stringify({ query, variables }),
      signal: AbortSignal.timeout(15000),
    });
    let json;
    try { json = await res.json(); } catch { throw new Error("Bad response (HTTP " + res.status + ")"); }
    if (token && json.errors?.[0]?.extensions?.code === "LOGIN_REQUIRED") write(null);
    return json;
  }

  const base64url = (bytes) => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  const random = () => base64url(crypto.getRandomValues(new Uint8Array(32)));
  const returnUrl = () => location.origin + location.pathname;
  const fail = (j) => new Error(j.errors?.[0] ? `${j.errors[0].extensions?.code || "ERROR"}: ${j.errors[0].message}` : "Sign in failed.");

  async function signIn() {
    const verifier = random(), state = random();
    const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    const j = await request(
      `mutation($appId: ID!, $returnUrl: String!, $challenge: String!, $scopes: [String!]!, $state: String) {
        startApiAppSignIn(appId: $appId, returnUrl: $returnUrl, challenge: $challenge, scopes: $scopes, state: $state) { url }
      }`,
      { appId: APP_ID, returnUrl: returnUrl(), challenge: base64url(new Uint8Array(hash)), scopes: SCOPES, state },
      null,
    );
    const url = j.data?.startApiAppSignIn?.url;
    if (!url) throw fail(j);
    sessionStorage.setItem(PENDING, JSON.stringify({ verifier, state }));
    location.assign(url);
  }

  // Call once on page load, before any hash routing.
  async function finish() {
    const answer = new URLSearchParams(location.hash.slice(1));
    if (!answer.has("code") && !answer.has("error")) return;
    history.replaceState(null, "", returnUrl());
    const started = JSON.parse(sessionStorage.getItem(PENDING) || "null");
    if (!started || answer.get("state") !== started.state) return;
    sessionStorage.removeItem(PENDING);
    if (answer.has("error")) throw new Error("You didn't approve the sign-in.");
    const j = await request(
      `mutation($appId: ID!, $code: String!, $verifier: String!) {
        exchangeApiAppCode(appId: $appId, code: $code, verifier: $verifier) { token scopes }
      }`,
      { appId: APP_ID, code: answer.get("code"), verifier: started.verifier },
      null,
    );
    const token = j.data?.exchangeApiAppCode?.token;
    if (!token) throw fail(j);
    write(token);
  }

  async function signOut() {
    const t = read();
    write(null);
    if (t) try { await request("mutation { logout }", {}, t); } catch {}
  }

  // End a token left over from the old password sign-in, then forget it.
  async function retire(storageKey, pick) {
    try {
      const raw = localStorage.getItem(storageKey);
      if (!raw) return;
      const old = pick(raw);
      if (old) await request("mutation { logout }", {}, old);
      localStorage.removeItem(storageKey);
    } catch {} // offline: try again next visit
  }

  window.CT = { token: read, request, signIn, finish, signOut, retire };
})();
