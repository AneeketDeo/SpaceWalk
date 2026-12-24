// AudioWorklet running on the browser's real-time C++ audio thread:
// resamples microphone input to 16 kHz mono 16-bit PCM in 40 ms (640-sample) chunks.

const TARGET_RATE = 16000;
const CHUNK_SAMPLES = 640;

class SpacewalkMicProcessor extends AudioWorkletProcessor {
  constructor() {
    super();
    this.out = new Int16Array(CHUNK_SAMPLES);
    this.length = 0;
    this.sum = 0;
    this.count = 0;
    this.phase = 0;
  }

  process([input]) {
    const channel = input && input[0];
    if (!channel) return true;
    for (let i = 0; i < channel.length; i++) {
      this.sum += channel[i];
      this.count++;
      this.phase += TARGET_RATE;
      if (this.phase < sampleRate) continue;
      this.phase -= sampleRate;
      const clamped = Math.max(-1, Math.min(1, this.sum / this.count));
      this.out[this.length++] = clamped * 32767;
      this.sum = 0;
      this.count = 0;
      if (this.length === CHUNK_SAMPLES) {
        this.port.postMessage(this.out.buffer, [this.out.buffer]);
        this.out = new Int16Array(CHUNK_SAMPLES);
        this.length = 0;
      }
    }
    return true;
  }
}

registerProcessor("spacewalk-mic", SpacewalkMicProcessor);
