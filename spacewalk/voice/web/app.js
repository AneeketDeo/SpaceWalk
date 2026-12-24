// Spacewalk Duplex Audio Engine (browser WebRTC AEC + Noise Suppression + sample-accurate Web Audio playback).

const SPEECH_RATE = 24000;
const REPLACED_CODE = 4000;
const METER_BARS = 28;

const $ = (id) => document.getElementById(id);
let ws = null;
let status = "offline";
let audio = null; // { ctx, stream, heard, spoken, playing: Set, next }

function connect() {
  ws = new WebSocket(`ws://${location.host}/ws`);
  ws.binaryType = "arraybuffer";
  ws.onmessage = (e) => {
    if (typeof e.data === "string") handle(JSON.parse(e.data));
    else play(e.data);
  };
  ws.onclose = (e) => {
    closeAudio();
    if (e.code === REPLACED_CODE) {
      setStatus("offline", "Opened in another tab.");
      return;
    }
    setStatus("offline", "Waiting for Spacewalk service...");
    setTimeout(connect, 1000);
  };
}

function send(event) {
  if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(event));
}

function handle(event) {
  if (event.type === "status") {
    if (event.status === "idle") closeAudio();
    setStatus(event.status, event.error || "");
  } else if (event.type === "listen") {
    void openAudio();
  } else if (event.type === "interrupted") {
    hush();
  }
}

async function openAudio() {
  closeAudio();
  const a = (audio = { ctx: new AudioContext(), playing: new Set(), next: 0 });
  try {
    a.stream = await navigator.mediaDevices.getUserMedia({
      audio: {
        echoCancellation: true,
        noiseSuppression: true,
        autoGainControl: true,
      },
    });
    if (audio !== a) {
      release(a);
      return;
    }
    await ensureRunning(a);
    await a.ctx.audioWorklet.addModule("/mic-worklet.js");
    if (audio !== a) return;

    a.spoken = a.ctx.createAnalyser();
    a.spoken.connect(a.ctx.destination);
    a.heard = a.ctx.createAnalyser();

    const mic = new AudioWorkletNode(a.ctx, "spacewalk-mic", { numberOfOutputs: 0 });
    mic.port.onmessage = (e) => {
      if (audio === a && ws && ws.readyState === WebSocket.OPEN) {
        ws.send(e.data);
      }
    };
    a.ctx.createMediaStreamSource(a.stream).connect(a.heard).connect(mic);
    send({ type: "mic", ok: true });
    setStatus("listening", "");
    drawMeter(a);
  } catch (e) {
    if (audio !== a) return;
    closeAudio();
    const msg = e && e.message ? e.message : String(e);
    setStatus("idle", `Mic error: ${msg}`);
    send({ type: "mic", error: msg });
  }
}

async function ensureRunning(a) {
  a.ctx.resume().catch(() => {});
  const started = new Promise((resolve) => {
    const check = () => {
      if (a.ctx.state !== "suspended") resolve();
    };
    a.ctx.addEventListener("statechange", check);
    check();
  });
  const timer = setTimeout(() => {
    if (audio === a) $("unlock").hidden = false;
  }, 600);
  await started;
  clearTimeout(timer);
  $("unlock").hidden = true;
}

// Sample-accurate Web Audio scheduled playback: zero jitter, zero Python GIL stutter!
function play(data) {
  const a = audio;
  if (!a || !a.spoken || !data.byteLength) return;
  const pcm = new Int16Array(data);
  const buffer = a.ctx.createBuffer(1, pcm.length, SPEECH_RATE);
  const out = buffer.getChannelData(0);
  for (let i = 0; i < pcm.length; i++) out[i] = pcm[i] / 32768;

  const piece = a.ctx.createBufferSource();
  piece.buffer = buffer;
  piece.connect(a.spoken);
  a.next = Math.max(a.next, a.ctx.currentTime + 0.04);
  piece.start(a.next);
  a.next += buffer.duration;
  a.playing.add(piece);
  piece.onended = () => {
    a.playing.delete(piece);
    render();
  };
  render();
}

function hush() {
  if (!audio) return;
  for (const piece of audio.playing) {
    piece.onended = null;
    try {
      piece.stop();
    } catch {
      // already stopped
    }
  }
  audio.playing.clear();
  audio.next = 0;
  render();
}

function closeAudio() {
  if (!audio) return;
  hush();
  release(audio);
  audio = null;
  $("unlock").hidden = true;
  for (const bar of $("meter").children) bar.style.transform = "";
}

function release(a) {
  for (const track of (a.stream && a.stream.getTracks()) || []) track.stop();
  if (a.ctx.state !== "closed") a.ctx.close().catch(() => {});
}

function drawMeter(a) {
  if (audio !== a) return;
  const source = a.playing.size ? a.spoken : a.heard;
  const wave = new Float32Array(source.fftSize);
  source.getFloatTimeDomainData(wave);
  const step = Math.floor(wave.length / METER_BARS);
  [...$("meter").children].forEach((bar, i) => {
    let peak = 0;
    for (let j = i * step; j < (i + 1) * step; j++) peak = Math.max(peak, Math.abs(wave[j]));
    bar.style.transform = `scaleY(${Math.max(0.08, Math.min(1, peak * 2.8))})`;
  });
  requestAnimationFrame(() => drawMeter(a));
}

function setStatus(next, errText = "") {
  status = next;
  $("error").textContent = errText;
  $("error").hidden = !errText;
  render();
}

function render() {
  const shown = status === "listening" && audio && audio.playing.size ? "speaking" : status;
  const el = $("status");
  el.dataset.state = shown;
  el.textContent = shown.toUpperCase();
}

for (let i = 0; i < METER_BARS; i++) $("meter").append(document.createElement("i"));
$("unlock").onclick = () => audio && audio.ctx.resume();
$("toggle").onclick = () => send({ type: "toggle" });
connect();
