"use strict";
const status = document.getElementById("status");
const login = document.getElementById("login");
const account = document.getElementById("account");
const identity = document.getElementById("identity");
let csrf = "";
const api = "/management/v1/auth";
function showLogin(message = "") {
  csrf = "";
  login.hidden = false;
  account.hidden = true;
  status.textContent = message;
}
async function refresh() {
  const response = await fetch(api + "/me", {cache: "no-store", credentials: "same-origin"});
  if (response.status === 401) { showLogin(); return; }
  if (!response.ok) throw new Error("Management unavailable.");
  const data = await response.json();
  csrf = data.csrf_token;
  identity.textContent = data.user.username + " · " + data.user.role;
  login.hidden = true;
  account.hidden = false;
  status.textContent = "";
}
login.addEventListener("submit", async event => {
  event.preventDefault();
  const button = login.querySelector("button");
  button.disabled = true;
  const password = document.getElementById("password");
  try {
    const body = JSON.stringify({username: document.getElementById("username").value, password: password.value});
    password.value = "";
    const response = await fetch(api + "/login", {method: "POST", headers: {"Content-Type": "application/json"}, body, credentials: "same-origin"});
    if (response.status === 429) { showLogin("Too many attempts. Try again in a minute."); return; }
    if (!response.ok) { showLogin("Sign-in failed. Check credentials or administrator setup."); return; }
    await refresh();
  } catch { showLogin("Management unavailable."); }
  finally { button.disabled = false; }
});
document.getElementById("logout").addEventListener("click", async () => {
  try {
    const response = await fetch(api + "/logout", {method: "POST", headers: {"X-CSRF-Token": csrf}, credentials: "same-origin"});
    if (!response.ok && response.status !== 401) throw new Error();
    showLogin("Signed out.");
  } catch { status.textContent = "Sign-out failed. Try again."; }
});
if (location.protocol !== "https:") {
  status.textContent = "HTTPS is required for sign-in. Configure the management TLS certificate and key.";
} else {
  refresh().catch(() => { status.textContent = "Management unavailable."; });
}
