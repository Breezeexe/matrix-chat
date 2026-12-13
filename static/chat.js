const el = id => document.getElementById(id);
const bytes = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const base64 = b => btoa(String.fromCharCode(...new Uint8Array(b)));
const utf8 = new TextEncoder();
let name, key, lastId = 0;

async function api(url, data) {
  const response = await fetch(url, data === undefined ? {} : {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(data)
  });
  if (!response.ok) {
    if (response.status === 401 && key && !el("room").hidden) location.reload();
    throw new Error(response.status === 401 ? "Войдите с правильным логином и паролем." :
      response.status === 429 ? "Слишком много попыток. Подождите минуту." : "Ошибка запроса: " + response.status);
  }
  return response;
}

function params(sender, nonce) {
  return {name: "AES-GCM", iv: nonce, additionalData: utf8.encode(sender)};
}
async function decrypt(row) {
  const plain = await crypto.subtle.decrypt(params(row.sender, bytes(row.nonce)), key, bytes(row.ciphertext));
  return new TextDecoder().decode(plain);
}

async function refresh() {
  try {
    const page = await (await api("/messages?after=" + lastId)).json();
    if (page.name !== name) return location.reload();
    for (const row of page.messages) {
      let text;
      try { text = await decrypt(row); }
      catch { text = "[Сообщение не прошло проверку ключа или целостности]"; }
      const li = document.createElement("li"), author = document.createElement("b");
      author.textContent = row.sender;
      li.append(author, text);
      if (row.sender === name) li.className = "mine";
      el("feed").append(li);
      lastId = row.id;
    }
    if (page.messages.length) el("feed").scrollTop = el("feed").scrollHeight;
    el("who").textContent = "На связи: " + name;
    setTimeout(refresh, page.messages.length === 100 ? 0 : 1000);
  } catch {
    el("who").textContent = "Связь потеряна. Переподключение…";
    setTimeout(refresh, 2000);
  }
}

async function openRoom(secret, first) {
  try {
    const raw = bytes(secret);
    if (raw.length !== 32) throw new Error();
    key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt","decrypt"]);
    if (first) await decrypt(first);
  } catch { throw new Error("Проверьте ключ комнаты: история не открыта."); }
  sessionStorage.setItem("roomKey", secret);
  el("secret").value = el("newkey").textContent = "";
  el("status").textContent = "";
  el("entrance").hidden = true;
  el("room").hidden = false;
  el("draft").focus();
  refresh();
}

async function showKeys() {
  const page = await (await api("/messages")).json();
  name = page.name;
  el("login").hidden = true;
  el("unlock").hidden = false;
  el("setup").hidden = page.messages.length > 0;
  el("unlock").onsubmit = async e => {
    e.preventDefault();
    try { await openRoom(el("secret").value.trim(), (await (await api("/messages")).json()).messages[0]); }
    catch (err) { el("status").textContent = err.message; }
  };
  if (sessionStorage.roomKey) await openRoom(sessionStorage.roomKey, page.messages[0]);
}

el("generate").onclick = () => {
  el("secret").value = el("newkey").textContent = base64(crypto.getRandomValues(new Uint8Array(32)));
};
el("login").onsubmit = async e => {
  e.preventDefault();
  try {
    await api("/login", {name: el("name").value.trim(), password: el("password").value});
    el("password").value = el("status").textContent = "";
    await showKeys();
  } catch (err) { el("status").textContent = err.message; }
};
el("compose").onsubmit = async e => {
  e.preventDefault();
  const draft = el("draft"), text = draft.value.trim();
  if (!text || draft.disabled) return;
  draft.disabled = true;
  try {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const cipher = await crypto.subtle.encrypt(params(name, iv), key, utf8.encode(text));
    await api("/messages", {nonce: base64(iv), ciphertext: base64(cipher)});
    draft.value = el("status").textContent = "";
  } catch { el("status").textContent = "Отправка не подтверждена. Проверьте историю перед повтором."; }
  finally { draft.disabled = false; draft.focus(); }
};
el("leave").onclick = async () => {
  try { await api("/logout", {}); sessionStorage.removeItem("roomKey"); location.reload(); }
  catch { el("status").textContent = "Не удалось выйти. Проверьте связь."; }
};
if (!crypto.subtle) {
  el("login").hidden = true;
  el("status").textContent = "Откройте доверенный HTTPS-адрес или используйте localhost.";
} else {
  try { await showKeys(); }
  catch (err) { if (el("login").hidden) el("status").textContent = err.message; }
}
