import { strict as assert } from "node:assert";
import { Buffer } from "node:buffer";

export const cert = Buffer.from(
  "MIHaMIGNoAMCAQICASQwBQYDK2VwMBcxFTATBgNVBAMMDGV4YW1wbGUudGVzdDAeFw0yNjAxMDEwMDAwMDBaFw0yNzAxMDEwMDAwMDBaMBcxFTATBgNVBAMMDGV4YW1wbGUudGVzdDAqMAUGAytlcAMhAAyFiKJ1l6zsWMP/5rUx3127tTMD0nYqqfvYNcm6qMi+MAUGAytlcANBAFhSmPgY7/u7A7aUNQ8uk2DFHwId+jAW3yJQAWoaGSis1Qf7X4fcphFXcbk+HuvwAkhpBdaxTUg5V6kkgE/5pgo=",
  "base64"
);
export const csr = Buffer.from(
  "MIGWMEoCAQAwFzEVMBMGA1UEAwwMZXhhbXBsZS50ZXN0MCowBQYDK2VwAyEADIWIonWXrOxYw//mtTHfXbu1MwPSdiqp+9g1ybqoyL6gADAFBgMrZXADQQANvBvObNnNpHHgMVoqL340R9yZhNuzo/pclgJ+gfyZhj5swXPFI03CxemtUNiAfB4pENO6DrZXXoBPeXsJzUgC",
  "base64"
);
export const dummy = Buffer.from("300d3000300506032b657003020000", "hex");
export const spki = cert.subarray(103, 147);
assert.deepEqual([cert.length, csr.length, dummy.length, spki.length], [221, 153, 15, 44]);
assert.deepEqual(spki, csr.subarray(33, 77));

export function makeInput(mixed = true) {
  const data = Buffer.alloc(1024 * 1024);
  let x = 0x12ab34cd;
  for (let i = 0; i < data.length; i++) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    data[i] = x & 255;
  }
  if (mixed) {
    data.set(cert, 131071);
    data.set(dummy, 400000);
    data.set(csr, 786431);
  }
  return data;
}
