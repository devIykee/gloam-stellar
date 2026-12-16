// A Gloam note, the same format on every chain:
//   commitment = Poseidon(secret, amount, asset)
//   nullifier  = Poseidon(secret, commitment)
// On Stellar `asset` is the asset contract's address input (field.ts: addressInput).
import { addressInput, isField, MAX_AMOUNT, randomSecret } from "./field.ts";
import { poseidon2, poseidon3 } from "./poseidon.ts";

export type Note = {
  /** The note's secret: whoever knows it can spend the note. */
  secret: bigint;
  amount: bigint;
  /** The asset contract (C... address). */
  asset: string;
  assetInput: bigint;
  commitment: bigint;
  nullifier: bigint;
  /** Leaf index in the vault's tree, once it is in. */
  index?: number;
};

export function makeNote(amount: bigint, asset: string, secret: bigint = randomSecret()): Note {
  if (amount <= 0n || amount > MAX_AMOUNT) throw new Error("A note's amount must be above 0 and fit an i128.");
  if (secret === 0n || !isField(secret)) throw new Error("A note's secret must be a nonzero field element.");
  const assetInput = addressInput(asset);
  const commitment = poseidon3(secret, amount, assetInput);
  return { secret, amount, asset, assetInput, commitment, nullifier: poseidon2(secret, commitment) };
}

/** A note as JSON (bigints as decimal strings), for saving. */
export function noteToJson(n: Note): Record<string, string | number> {
  const o: Record<string, string | number> = {
    secret: n.secret.toString(),
    amount: n.amount.toString(),
    asset: n.asset,
    commitment: n.commitment.toString(),
    nullifier: n.nullifier.toString(),
  };
  if (n.index !== undefined) o.index = n.index;
  return o;
}

export function noteFromJson(o: Record<string, string | number>): Note {
  const n = makeNote(BigInt(o.amount!), String(o.asset), BigInt(o.secret!));
  if (n.commitment.toString() !== String(o.commitment)) throw new Error("A saved note does not match its commitment.");
  if (o.index !== undefined) n.index = Number(o.index);
  return n;
}
