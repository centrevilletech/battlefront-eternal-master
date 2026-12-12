// One target, sampled from the server's infantry state. Never interpolate
// across a missing sample or a new life, or invent other players' locations.
const enc = new TextEncoder();
const bytes = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
export const hex = (value) => Array.from(new Uint8Array(value), (x) => x.toString(16).padStart(2, "0")).join("");
export const digest = async (s) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
export const el = (tag, text, cls) => {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
};

export async function verify(row) {
  const key = await crypto.subtle.importKey("spki", bytes(row.publicKey), { name: "Ed25519" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("Ed25519", key, bytes(row.signature), enc.encode("BFE/review/1\n" + row.payload));
  const clip = JSON.parse(row.payload);
  if (!ok || clip.v !== 1 || clip.server !== row.server || clip.network !== row.scope ||
      await digest(row.publicKey) !== row.server) {
    throw new Error("The clip signature or source is invalid. Review stopped.");
  }
  return clip;
}

function draw(canvas, track, tick) {
  const ctx = canvas.getContext("2d"), w = canvas.width, h = canvas.height;
  ctx.clearRect(0, 0, w, h);
  if (!track.length) return;
  const xs = track.map((p) => p[1]), zs = track.map((p) => p[3]);
  const midX = (Math.min(...xs) + Math.max(...xs)) / 2, midZ = (Math.min(...zs) + Math.max(...zs)) / 2;
  const scale = Math.min((w - 130) / Math.max(2000, Math.max(...xs) - Math.min(...xs)),
    (h - 130) / Math.max(1200, Math.max(...zs) - Math.min(...zs)));
  const x = (point) => w / 2 + (point[1] - midX) * scale;
  const y = (point) => h / 2 - (point[3] - midZ) * scale;
  const step = 10 ** Math.ceil(Math.log10(75 / scale));
  ctx.lineWidth = 1.4;
  ctx.strokeStyle = "#24333f";
  ctx.beginPath();
  for (let col = w / 2 % (step * scale); col < w; col += step * scale) {
    ctx.moveTo(col, 0); ctx.lineTo(col, h);
  }
  for (let row = h / 2 % (step * scale); row < h; row += step * scale) {
    ctx.moveTo(0, row); ctx.lineTo(w, row);
  }
  ctx.stroke();
  ctx.font = "20px system-ui";
  ctx.fillStyle = "#a0b4c5";
  ctx.fillText("Grid " + (step / 100) + " m     +Z ↑     +X →", 18, h - 16);
  ctx.lineWidth = 4;
  ctx.lineCap = "round";
  for (const [i, p] of track.entries()) {
    const last = track[i - 1];
    ctx.strokeStyle = p[0] <= tick ? "#74e3c5" : "#475e70";
    ctx.beginPath();
    if (last && p[5] === last[5] && p[0] - last[0] <= 12) ctx.moveTo(x(last), y(last));
    else ctx.moveTo(x(p) - 1, y(p));
    ctx.lineTo(x(p), y(p));
    ctx.stroke();
  }
  const sample = track.findLast((p) => p[0] <= tick);
  if (!sample || tick - sample[0] >= 12) {
    ctx.fillStyle = "#ffc789";
    ctx.fillText("No position at this tick", 18, 30);
    return;
  }
  ctx.save();
  ctx.translate(x(sample), y(sample));
  ctx.rotate(sample[4] / 1000);
  ctx.beginPath();
  ctx.moveTo(0, -34); ctx.lineTo(-12, 12); ctx.lineTo(0, 6); ctx.lineTo(12, 12); ctx.closePath();
  ctx.fillStyle = "#ffc789"; ctx.strokeStyle = "#0a1118";
  ctx.stroke(); ctx.fill();
  ctx.restore();
}

const whole = (x) => x == null ? "—" : Math.round(x).toLocaleString();

export function player(container, clip) {
  const track = clip.track, samples = [...clip.before, ...clip.after];
  if (!track.length && !samples.length) {
    container.append(el("p", "There are no position or decision samples for this report.", "notice"));
    return;
  }
  const times = [clip.tick, ...track.map((p) => p[0]), ...samples.map((s) => s.tick)];
  const start = Math.min(...times), end = Math.max(...times);
  const controls = el("div", undefined, "clip");
  const canvas = el("canvas");
  canvas.width = 1024; canvas.height = 480;
  canvas.setAttribute("aria-label", "Recorded path of the reported player, with current aim heading");
  const legend = el("p", track.length ?
    "Recorded path and heading at 5 Hz. Gray shows later movement. Gaps include respawns and time in vehicles." :
    "No infantry positions recorded. Only server counters are available.");
  if (track.length) controls.append(canvas);
  const transport = el("div", undefined, "transport");
  const play = el("button", "Play"), marker = el("button", "Report tick"), stamp = el("span", "", "mono");
  const speed = el("select");
  speed.setAttribute("aria-label", "Playback speed");
  for (const s of [0.25, 0.5, 1, 2, 4]) speed.add(new Option(s + "×", s, s === 1, s === 1));
  const bar = el("input");
  bar.type = "range"; bar.min = start; bar.max = end; bar.step = 1; bar.value = clip.tick;
  bar.setAttribute("aria-label", "Match tick");
  transport.append(play, speed, marker, stamp);
  controls.append(transport, bar);
  const metrics = el("div", undefined, "metrics"), description = el("p");
  container.append(controls, legend, el("h3", "Cumulative server counters"), description, metrics,
    el("p", "A timing disagreement can reflect connection quality. These samples alone cannot establish cheating.", "notice"));
  function render() {
    const tick = Number(bar.value);
    const delta = (tick - clip.tick) / 60;
    stamp.textContent = "Tick " + tick + " · " + (delta > 0 ? "+" : "") + delta.toFixed(2) + " s";
    if (track.length) draw(canvas, track, tick);
    const s = samples.findLast((p) => p.tick <= tick);
    metrics.replaceChildren();
    if (!s) { description.textContent = "No counters yet."; return; }
    description.textContent = "Sample at tick " + s.tick + " · " + (s.enforcing ? "Limits enforced" : "Observation mode");
    for (const [name, value] of [
      ["Accepted", s.accepted], ["Rejected", s.rejected], ["Controls dropped", s.droppedControls],
      ["Presses", s.presses], ["Late", s.late], ["Outside life", s.outsideLife],
      ["Views", s.views], ["Limited views", s.limitedViews], ["Divergent aim", s.divergentAim],
      ["RTT in ms", s.rttMs], ["View p99 in ticks", s.requestedP99Ticks], ["Rewind in ticks", s.rewindTicks],
    ]) {
      const item = el("div", name, "metric");
      item.append(el("strong", whole(value)));
      metrics.append(item);
    }
  }
  let frame = 0, last = 0, position = 0, drawn = -1;
  function pause() {
    cancelAnimationFrame(frame);
    frame = 0; play.textContent = "Play";
  }
  function advance(time) {
    if (!container.isConnected || document.hidden) { pause(); return; }
    position = Math.min(end, position + (time - last) * 0.06 * Number(speed.value));
    last = time;
    bar.value = Math.floor(position);
    if (Math.floor(position / 3) !== drawn || position === end) {
      drawn = Math.floor(position / 3); render();
    }
    if (position >= end) pause();
    else frame = requestAnimationFrame(advance);
  }
  play.disabled = start === end;
  play.onclick = () => {
    if (frame) { pause(); return; }
    play.textContent = "Pause";
    last = performance.now();
    position = Number(bar.value) === end ? start : Number(bar.value);
    frame = requestAnimationFrame(advance);
  };
  bar.oninput = () => { pause(); render(); };
  marker.onclick = () => { pause(); bar.value = clip.tick; render(); };
  render();
}
