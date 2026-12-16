// Keccak-256 (the original padding, as the vault and the verifier use for proof hashes).
import { keccak_256 } from "@noble/hashes/sha3.js";

export function keccak256(b: Uint8Array): Uint8Array {
  return keccak_256(b);
}
