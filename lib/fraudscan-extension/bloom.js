// Mirror of the Python Bloom in fraudscan.py. The hash is FNV-1a 32 applied
// twice precisely because it reproduces here with Math.imul and no BigInt.
// The salt comes from the generated manifest, never hardcoded: if the two sides
// ever disagree on it, every lookup silently returns "not present".

function fnv1a32(bytes) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < bytes.length; i++) {
    hash = Math.imul(hash ^ bytes[i], 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

export class Bloom {
  constructor(bits, meta) {
    this.bits = bits;
    this.m = meta.m;
    this.k = meta.k;
    this.salt = meta.salt;
    this.encoder = new TextEncoder();
  }

  static fromBuffer(buffer, meta) {
    return new Bloom(new Uint8Array(buffer), meta);
  }

  has(value) {
    const h1 = fnv1a32(this.encoder.encode(value));
    // The >>> 0 is not decoration: `| 1` yields a SIGNED int32, so without it
    // h2 goes negative above 2^31, every position goes negative, and the filter
    // quietly answers "absent" for everything it contains.
    const h2 = (fnv1a32(this.encoder.encode(value + this.salt)) | 1) >>> 0;
    for (let i = 0; i < this.k; i++) {
      // h1 + i*h2 peaks around 3.4e10: past 2^32 but exact in float64, so the
      // modulo is safe. Math.imul here would wrap and break it.
      const position = (h1 + i * h2) % this.m;
      if (!(this.bits[position >> 3] & (1 << (position & 7)))) return false;
    }
    return true;
  }
}
