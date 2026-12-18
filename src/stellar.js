import * as StellarSdk from "@stellar/stellar-sdk";

export const HORIZON = "https://horizon-testnet.stellar.org";
export const server = new StellarSdk.Horizon.Server(HORIZON);
export const PASSPHRASE = StellarSdk.Networks.TESTNET;

// Submit via plain fetch with retries (SDK transport can stall behind proxies).
export async function submit(tx) {
  const body = new URLSearchParams({ tx: tx.toEnvelope().toXDR("base64") });
  let lastErr;
  for (let i = 0; i < 3; i++) {
    try {
      const r = await fetch(`${HORIZON}/transactions`, { method: "POST", body, signal: AbortSignal.timeout(45000) });
      const j = await r.json();
      if (r.ok) return j;
      throw new Error(`horizon ${r.status}: ${JSON.stringify(j.extras?.result_codes || j.title)}`);
    } catch (e) { lastErr = e; if (/horizon 4/.test(e.message)) throw e; }
  }
  throw lastErr;
}

export async function fundTestnet(publicKey) {
  const r = await fetch(`https://friendbot.stellar.org/?addr=${encodeURIComponent(publicKey)}`);
  if (!r.ok) throw new Error(`friendbot ${r.status}`);
  return r.json();
}

// Turn the agent account into a 2-of-2: agent key (weight 1) + firewall
// co-signer (weight 1), medium threshold 2. The agent alone can no
// longer move funds — every payment needs the firewall's co-signature,
// which is only produced when the policy engine approves.
export async function armMultisig(agentKeypair, firewallPublicKey) {
  const account = await server.loadAccount(agentKeypair.publicKey());
  const tx = new StellarSdk.TransactionBuilder(account, { fee: StellarSdk.BASE_FEE, networkPassphrase: PASSPHRASE })
    .addOperation(StellarSdk.Operation.setOptions({
      signer: { ed25519PublicKey: firewallPublicKey, weight: 1 },
      masterWeight: 1, lowThreshold: 1, medThreshold: 2, highThreshold: 2,
    }))
    .setTimeout(120).build();
  tx.sign(agentKeypair);
  return submit(tx);
}

export async function buildPayment(agentPublicKey, destination, amount, memo) {
  const account = await server.loadAccount(agentPublicKey);
  return new StellarSdk.TransactionBuilder(account, { fee: StellarSdk.BASE_FEE, networkPassphrase: PASSPHRASE })
    .addOperation(StellarSdk.Operation.payment({ destination, asset: StellarSdk.Asset.native(), amount: String(amount) }))
    .addMemo(StellarSdk.Memo.text((memo || "orbit-guard").slice(0, 28)))
    .setTimeout(120).build();
}
