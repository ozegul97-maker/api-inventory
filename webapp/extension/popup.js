import { parseHosts } from "./lib.js";

const $ = id => document.getElementById(id);
let tab = null;
let timer = null;

function msg(m) { return chrome.runtime.sendMessage(m); }

async function init() {
  [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const saved = await chrome.storage.local.get(["server", "project", "key", "hosts"]);
  $("server").value = saved.server || "";
  $("project").value = saved.project || "";
  $("key").value = saved.key || "";
  let host = "";
  try { const u = new URL(tab.url); if (u.protocol.startsWith("http")) host = u.host; } catch { /* no url */ }
  $("hosts").value = host || saved.hosts || "";
  $("go").addEventListener("click", onGo);
  $("send").addEventListener("click", async () => { render(await msg({ type: "flush", tabId: tab.id })); });
  render(await msg({ type: "status", tabId: tab.id }));
  timer = setInterval(async () => render(await msg({ type: "status", tabId: tab.id })), 1500);
}

function render(st) {
  const running = !!(st && st.running);
  $("setup").hidden = running;
  $("go").textContent = running ? "Stop capture" : "Start capture";
  $("go").className = running ? "stop" : "";
  $("send").hidden = !running;
  $("note").hidden = running;
  const box = $("status");
  if (running || (st && (st.error || st.captured))) {
    box.hidden = false;
    box.className = "status " + (st.error ? "err" : running ? "on" : "");
    const parts = [];
    if (running) parts.push(`Capturing ${st.hosts.join(", ")}`);
    parts.push(`${st.captured || 0} requests captured, ${st.sent || 0} sent in ${st.batches || 0} batch${st.batches === 1 ? "" : "es"}`);
    if (running && st.waiting) parts.push(`${st.waiting} waiting to be sent`);
    if (st.error) parts.push(st.error);
    box.textContent = parts.join(". ") + ".";
  } else {
    box.hidden = true;
  }
}

async function onGo() {
  const st = await msg({ type: "status", tabId: tab.id });
  if (st && st.running) { render(await msg({ type: "stop", tabId: tab.id })); return; }

  const server = $("server").value.trim().replace(/\/+$/, "");
  const project = $("project").value.trim();
  const key = $("key").value.trim();
  const hosts = parseHosts($("hosts").value);
  const problem = !/^https?:\/\/.+/.test(server) ? "Enter the website address, starting with https://"
    : !/^\d+$/.test(project) ? "The project number is the number in your project's address, like 1."
    : !key.startsWith("aik_") ? "Paste your API key (it starts with aik_)."
    : !hosts.length ? "Enter the domain you want to check."
    : !$("consent").checked ? "Tick the box to confirm you may test this site."
    : "";
  if (problem) { render({ running: false, error: problem, captured: 0 }); return; }

  const origin = new URL(server).origin + "/*";
  if (!(await chrome.permissions.contains({ origins: [origin] }))) {
    const ok = await chrome.permissions.request({ origins: [origin] });
    if (!ok) { render({ running: false, error: "Allow access to the website so captured traffic can be sent.", captured: 0 }); return; }
  }
  await chrome.storage.local.set({ server, project, key, hosts: hosts.join(", ") });
  const result = await msg({ type: "start", tabId: tab.id, server, project, key, hosts });
  if (result && result.error) render({ running: false, error: result.error, captured: 0 });
  else render(result);
}

init();
addEventListener("unload", () => clearInterval(timer));
