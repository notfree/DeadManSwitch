"use strict";
(() => {
  const panel = document.getElementById("live-countdown");
  if (!panel) return;
  const display = panel.querySelector("#counter");
  const phase = panel.querySelector("#counter-phase");
  const utc = panel.querySelector("#counter-utc");
  const sync = panel.querySelector("#counter-sync");
  const ring = panel.querySelector(".dial-progress");
  let sample, received = 0, stale = false;
  const pad = (value, n) => String(value).padStart(n, "0");
  const setText = (node, value) => { if (node.textContent !== value) node.textContent = value; };
  function draw(now) {
    if (!sample || stale || now - received > 6500) {
      setText(phase, stale || sample ? "Clock updates unavailable; reload or sign in again." : "Waiting for server clock…");
      setText(display, "--:--.---");
      ring.setAttribute("stroke-dasharray", "0 100");
    } else {
      const clock = sample.server_time_ms + Math.max(0, now - received);
      const end = sample.phase_deadline_ms;
      const ms = end === null ? 0 : Math.max(0, Math.floor(end - clock));
      const fraction = end === null ? 0 : Math.min(100, 100 * ms / Math.max(1, end - sample.phase_start_ms));
      panel.dataset.phase = sample.state;
      ring.setAttribute("stroke-dasharray", fraction + " 100");
      setText(display, end === null && sample.state !== "simulated" ? "--:--.---" :
        pad(Math.floor(ms / 3600000), 2) + ":" + pad(Math.floor(ms / 60000) % 60, 2) + ":" +
        pad(Math.floor(ms / 1000) % 60, 2) + "." + pad(ms % 1000, 3));
      setText(utc, new Date(clock).toISOString().slice(0, 19).replace("T", " ") + "Z");
      setText(sync, "Host NTP: " + sample.host_ntp);
      const labels = {armed: "Time until check-in is due", grace: "Grace period",
        paused: "Paused", simulated: "Sequence complete · nothing was sent"};
      setText(phase, sample.watcher_stopped ? "Watcher stopped · timer is not advancing on the server" :
        sample.halted ? "Emergency halt" : end !== null && ms === 0 ?
          "Waiting for the server to confirm the next phase…" : labels[sample.state]);
    }
    requestAnimationFrame(draw);
  }
  async function refresh() {
    try {
      const r = await fetch(panel.dataset.timer, {cache: "no-store", signal: AbortSignal.timeout(3500)});
      if (!r.ok) throw new Error("Timer unavailable");
      sample = await r.json();
      received = performance.now();
      stale = false;
    } catch {
      stale = true;
    } finally {
      setTimeout(refresh, 2000);
    }
  }
  requestAnimationFrame(draw);
  refresh();
})();
