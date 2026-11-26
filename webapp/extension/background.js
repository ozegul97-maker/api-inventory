// Captures the network traffic of ONE tab with the Chrome debugger, keeps only requests to the chosen
// domains, removes secrets, and sends batches to the API Inventory website.
import { buildEvent, hostAllowed, isStaticType, isTextMime, MAX_BODY } from "./lib.js";

const FLUSH_EVENTS = 200;          // send when this many events are waiting...
const FLUSH_BYTES = 3 * 1024 * 1024;
const FLUSH_SECONDS = 120;         // ...or when the oldest waiting event is this old
const CHUNK_BYTES = 8 * 1024 * 1024;

const sessions = new Map();        // tabId -> session

// Chrome may restart this worker while a capture runs; restore running captures from storage.
const ready = (async () => {
  const { sessions: saved } = await chrome.storage.session.get("sessions");
  for (const d of saved || []) {
    if (sessions.has(d.tabId)) continue;
    const s = newSession(d.tabId, d);
    s.captured = d.captured; s.sent = d.sent; s.batches = d.batches;
    sessions.set(d.tabId, s);
  }
})();

function newSession(tabId, cfg) {
  return { tabId, hosts: cfg.hosts, server: cfg.server.replace(/\/+$/, ""), project: cfg.project, key: cfg.key,
    entries: new Map(), buffer: [], bytes: 0, oldest: 0, captured: 0, sent: 0, batches: 0,
    error: "", running: true, flushing: false };
}

function publicStatus(s) {
  return s ? { running: s.running, captured: s.captured, sent: s.sent, batches: s.batches,
    waiting: s.buffer.length, error: s.error, hosts: s.hosts } : { running: false };
}

async function persist() {
  const data = [...sessions.values()].filter(s => s.running).map(s => ({
    tabId: s.tabId, hosts: s.hosts, server: s.server, project: s.project, key: s.key,
    captured: s.captured, sent: s.sent, batches: s.batches }));
  await chrome.storage.session.set({ sessions: data });
}

async function start(cfg) {
  const { tabId } = cfg;
  if (sessions.get(tabId)?.running) return publicStatus(sessions.get(tabId));
  const s = newSession(tabId, cfg);
  await chrome.debugger.attach({ tabId }, "1.3");
  await chrome.debugger.sendCommand({ tabId }, "Network.enable", { maxPostDataSize: MAX_BODY });
  sessions.set(tabId, s);
  await persist();
  chrome.alarms.create("flush", { periodInMinutes: 0.5 });
  return publicStatus(s);
}

async function stop(tabId, error = "") {
  const s = sessions.get(tabId);
  if (!s) return { running: false };
  s.running = false;
  if (error) s.error = error;
  try { await chrome.debugger.detach({ tabId }); } catch { /* already detached */ }
  await flush(s, true);
  await persist();
  return publicStatus(s);
}

async function flush(s, force = false) {
  if (s.flushing || !s.buffer.length) return;
  const age = (Date.now() - s.oldest) / 1000;
  if (!force && s.buffer.length < FLUSH_EVENTS && s.bytes < FLUSH_BYTES && age < FLUSH_SECONDS) return;
  s.flushing = true;
  const host = s.hosts[0] || "site";
  try {
    while (s.buffer.length) {
      let size = 0, n = 0;
      while (n < s.buffer.length && (n === 0 || size + JSON.stringify(s.buffer[n]).length < CHUNK_BYTES)) {
        size += JSON.stringify(s.buffer[n]).length; n++;
      }
      const chunk = s.buffer.slice(0, n);
      const label = encodeURIComponent(`Extension: ${host} ${new Date().toISOString().slice(0, 16).replace("T", " ")}`);
      const resp = await fetch(`${s.server}/api/projects/${s.project}/captures?label=${label}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-API-Key": s.key },
        body: JSON.stringify({ events: chunk }),
      });
      if (resp.status === 401) { s.error = "The website rejected the API key."; s.running = false; await detachQuietly(s); return; }
      if (resp.status === 404) { s.error = "Project not found. Check the project number."; s.running = false; await detachQuietly(s); return; }
      if (resp.status === 422) {          // none of the events looked like API traffic: drop them
        s.buffer.splice(0, n);
      } else if (!resp.ok) {
        s.error = `The website answered ${resp.status}. Will retry.`;
        return;
      } else {
        s.buffer.splice(0, n);
        s.sent += chunk.length; s.batches += 1; s.error = "";
      }
    }
    s.bytes = 0; s.oldest = 0;
  } catch (e) {
    s.error = "Can't reach the website. Will retry.";
  } finally {
    s.flushing = false;
    await persist();
  }
}

async function detachQuietly(s) {
  try { await chrome.debugger.detach({ tabId: s.tabId }); } catch { /* ignore */ }
}

function lower(h) {
  const o = {};
  for (const [k, v] of Object.entries(h || {})) o[k.toLowerCase()] = String(v);
  return o;
}

function finish(s, entry) {
  const event = buildEvent(entry);
  const size = JSON.stringify(event).length;
  if (!s.buffer.length) s.oldest = Date.now();
  s.buffer.push(event);
  s.bytes += size;
  s.captured += 1;
  flush(s);
}

chrome.debugger.onEvent.addListener(async (source, method, p) => {
  await ready;
  const s = sessions.get(source.tabId);
  if (!s || !s.running) return;
  const id = p.requestId;
  switch (method) {
    case "Network.requestWillBeSent": {
      if (p.redirectResponse) {
        const prev = s.entries.get(id);
        if (prev) {
          prev.status = p.redirectResponse.status;
          prev.respHeaders = { ...prev.respHeaders, ...lower(p.redirectResponse.headers) };
          s.entries.delete(id);
          finish(s, prev);
        }
      }
      const r = p.request;
      if (isStaticType(p.type) || r.method === "OPTIONS" || !hostAllowed(r.url, s.hosts)) return;
      s.entries.set(id, { method: r.method, url: r.url, time: Date.now(), reqHeaders: lower(r.headers),
        reqBody: r.postData || "", hasPost: !!r.hasPostData, respHeaders: {}, status: 0, mime: "" });
      break;
    }
    case "Network.requestWillBeSentExtraInfo": {
      const e = s.entries.get(id);
      if (e) e.reqHeaders = { ...e.reqHeaders, ...lower(p.headers) };
      break;
    }
    case "Network.responseReceived": {
      const e = s.entries.get(id);
      if (e) { e.status = p.response.status; e.mime = p.response.mimeType;
        e.respHeaders = { ...e.respHeaders, ...lower(p.response.headers) }; }
      break;
    }
    case "Network.responseReceivedExtraInfo": {
      const e = s.entries.get(id);
      if (e) e.respHeaders = { ...e.respHeaders, ...lower(p.headers) };
      break;
    }
    case "Network.loadingFinished": {
      const e = s.entries.get(id);
      if (!e) return;
      s.entries.delete(id);
      try {
        if (!e.reqBody && e.hasPost) {
          const post = await chrome.debugger.sendCommand({ tabId: s.tabId }, "Network.getRequestPostData", { requestId: id });
          e.reqBody = post.postData || "";
        }
      } catch { /* body not available */ }
      if (e.status !== 204 && e.status !== 304 && isTextMime(e.mime)) {
        try {
          const b = await chrome.debugger.sendCommand({ tabId: s.tabId }, "Network.getResponseBody", { requestId: id });
          if (!b.base64Encoded) e.respBody = b.body;
        } catch { /* body not available */ }
      }
      finish(s, e);
      break;
    }
    case "Network.loadingFailed":
      s.entries.delete(id);
      break;
  }
});

chrome.debugger.onDetach.addListener((source, reason) => {
  const s = sessions.get(source.tabId);
  if (s && s.running) {      // the person closed the "debugging" bar, or the tab went away
    s.running = false;
    flush(s, true).then(persist);
  }
});

chrome.tabs.onRemoved.addListener(tabId => { if (sessions.get(tabId)?.running) stop(tabId); });

chrome.alarms.onAlarm.addListener(() => { for (const s of sessions.values()) flush(s); });

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    await ready;
    if (msg.type === "start") return start(msg);
    if (msg.type === "stop") return stop(msg.tabId);
    if (msg.type === "flush") { const s = sessions.get(msg.tabId); if (s) await flush(s, true); return publicStatus(s); }
    if (msg.type === "status") return publicStatus(sessions.get(msg.tabId));
    return { error: "unknown message" };
  })().then(sendResponse).catch(e => sendResponse({ error: String(e.message || e) }));
  return true;
});
