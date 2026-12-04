"use strict";
(() => {
  const root = document.getElementById("private-vault");
  if (!root) return;
  const get = id => root.querySelector("#vault-" + id);
  const status = message => { get("status").textContent = message; };
  const controls = get("controls");
  if (!window.isSecureContext || !globalThis.crypto?.subtle ||
      !["localhost", "127.0.0.1"].includes(location.hostname)) {
    status("Locked: use a trusted localhost connection or SSH tunnel.");
    return;
  }
  const api = root.dataset.api;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", {fatal:true});
  const magic = encoder.encode("DMSV1");
  const max = 1_048_576;
  let objectUrl;
  let busy = false;
  function forgetOutput() {
    if (objectUrl) URL.revokeObjectURL(objectUrl);
    objectUrl = undefined;
    get("download").removeAttribute("href");
    get("download").hidden = true;
    get("output").value = "";
    get("output").hidden = true;
  }
  function clear() {
    for (const name of ["note", "file", "pass"]) get(name).value = "";
    forgetOutput();
  }
  window.addEventListener("pagehide", clear);
  async function derive(passphrase, salt) {
    const bytes = encoder.encode(passphrase);
    try {
      const base = await crypto.subtle.importKey("raw", bytes, "PBKDF2", false, ["deriveKey"]);
      return await crypto.subtle.deriveKey({name:"PBKDF2", hash:"SHA-256", salt, iterations:600000},
        base, {name:"AES-GCM", length:256}, false, ["encrypt", "decrypt"]);
    } finally {
      bytes.fill(0);
    }
  }
  function algorithm(header) {
    return {name:"AES-GCM", iv:header.subarray(37, 49), additionalData:header, tagLength:128};
  }
  async function request(suffix="", options={}) {
    const response = await fetch(api + suffix, {cache:"no-store", redirect:"error",
      signal:AbortSignal.timeout(8000), ...options});
    if (!response.ok) {
      const error = await response.json().catch(() => ({}));
      throw new Error(error.error || "Vault request failed");
    }
    return response;
  }
  async function refresh(selectId) {
    const {entries} = await (await request()).json();
    get("items").replaceChildren(...entries.map(id => new Option("Entry " + id.slice(0, 12), id)));
    if (selectId) get("items").value = selectId;
  }
  async function save() {
    status("Encrypting entry…");
    const passphrase = get("pass").value;
    if (passphrase.length < 16) throw new Error("Use a unique passphrase of at least 16 characters.");
    const file = get("file").files[0];
    const note = get("note").value;
    if ((!file && !note) || (file && note)) throw new Error("Enter a note or choose a file, not both.");
    if (file && file.size > max) throw new Error("Maximum file size is 1 MiB.");
    const content = file ? new Uint8Array(await file.arrayBuffer()) : encoder.encode(note);
    if (content.length > max) throw new Error("Maximum entry size is 1 MiB.");
    const plaintext = new Uint8Array(content.length + 1);
    plaintext[0] = file ? 1 : 0;
    plaintext.set(content, 1);
    const header = new Uint8Array(49);
    header.set(magic);
    header.set(crypto.getRandomValues(new Uint8Array(44)), 5);
    let encrypted;
    try {
      const key = await derive(passphrase, header.subarray(21, 37));
      encrypted = await crypto.subtle.encrypt(algorithm(header), key, plaintext);
    } finally {
      plaintext.fill(0);
      content.fill(0);
      clear();
    }
    const blob = new Blob([header, encrypted], {type:"application/octet-stream"});
    const result = await (await request("", {method:"POST", body:blob,
      headers:{"Content-Type":"application/octet-stream", "X-DMS-CSRF":root.dataset.csrf}})).json();
    try {
      await refresh(result.id);
      status("Encrypted entry saved.");
    } catch { status("Entry saved; reload to see it in the list."); }
  }
  async function open() {
    const id = get("items").value;
    const passphrase = get("pass").value;
    get("pass").value = "";
    forgetOutput();
    if (!/^[a-f0-9]{32}$/.test(id) || !passphrase) throw new Error("Choose an entry and enter its passphrase.");
    const envelope = new Uint8Array(await (await request("/" + id)).arrayBuffer());
    const header = envelope.subarray(0, 49);
    const returned = [...header.subarray(5, 21)].map(n => n.toString(16).padStart(2, "0")).join("");
    if (envelope.length < 66 || returned !== id || !magic.every((n, i) => n === header[i])) {
      throw new Error("Invalid encrypted entry.");
    }
    const key = await derive(passphrase, header.subarray(21, 37));
    let plaintext;
    try {
      plaintext = new Uint8Array(await crypto.subtle.decrypt(algorithm(header), key, envelope.subarray(49)));
    } catch {
      throw new Error("Could not unlock. Check your passphrase; the entry may also be damaged.");
    }
    try {
      if (plaintext[0] === 0) {
        get("output").value = decoder.decode(plaintext.subarray(1));
        get("output").hidden = false;
      } else if (plaintext[0] === 1) {
        objectUrl = URL.createObjectURL(new Blob([plaintext.subarray(1)], {type:"application/octet-stream"}));
        const link = get("download");
        link.href = objectUrl;
        link.download = "vault-" + id.slice(0, 12) + ".bin";
        link.hidden = false;
      } else throw new Error("Unknown entry type.");
      status("Unlocked on this device only. Clear it when finished.");
    } finally {
      plaintext.fill(0);
    }
  }
  function run(fn) {
    return async () => {
      if (busy) return;
      busy = true;
      controls.disabled = true;
      try { await fn(); } catch (error) { status(error.message); }
      finally { controls.disabled = false; busy = false; }
    };
  }
  get("save").addEventListener("click", run(save));
  get("open").addEventListener("click", run(open));
  get("lock").addEventListener("click", () => { clear(); status("Plaintext cleared from the page."); });
  run(async () => { await refresh(); status("Vault ready."); })();
})();
