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

export async function buildPayment(agentPublicKey, destination, amount, memo, asset) {
  const account = await server.loadAccount(agentPublicKey);
  return new StellarSdk.TransactionBuilder(account, { fee: StellarSdk.BASE_FEE, networkPassphrase: PASSPHRASE })
    .addOperation(StellarSdk.Operation.payment({ destination, asset: asset || StellarSdk.Asset.native(), amount: String(amount) }))
    .addMemo(StellarSdk.Memo.text((memo || "orbit-guard").slice(0, 28)))
    .setTimeout(120).build();
}

// Circle's official USDC issuer on Stellar testnet.
export const USDC_TESTNET_ISSUER = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
export const usdcAsset = () => new StellarSdk.Asset("USDC", USDC_TESTNET_ISSUER);

// Open a trustline so an account can hold testnet USDC. Done before the
// multisig is armed (owner setup), signed by the account itself.
export async function openTrustline(keypair, asset) {
  const account = await server.loadAccount(keypair.publicKey());
  const tx = new StellarSdk.TransactionBuilder(account, { fee: StellarSdk.BASE_FEE, networkPassphrase: PASSPHRASE })
    .addOperation(StellarSdk.Operation.changeTrust({ asset }))
    .setTimeout(120).build();
  tx.sign(keypair);
  return submit(tx);
}

// Buy testnet USDC with XLM on the Stellar DEX (path payment strict
// receive to self). Owner setup step, before multisig arming; the
// agent's spendable USDC balance is then guarded by the firewall.
export async function buyUsdcOnDex(keypair, usdcAmount, sendMaxXlm) {
  const account = await server.loadAccount(keypair.publicKey());
  const tx = new StellarSdk.TransactionBuilder(account, { fee: StellarSdk.BASE_FEE, networkPassphrase: PASSPHRASE })
    .addOperation(StellarSdk.Operation.pathPaymentStrictReceive({
      sendAsset: StellarSdk.Asset.native(),
      sendMax: String(sendMaxXlm),
      destination: keypair.publicKey(),
      destAsset: usdcAsset(),
      destAmount: String(usdcAmount),
      path: [],
    }))
    .addMemo(StellarSdk.Memo.text("orbit-guard usdc setup"))
    .setTimeout(120).build();
  tx.sign(keypair);
  return submit(tx);
}

export async function accountBalances(publicKey) {
  const account = await server.loadAccount(publicKey);
  return account.balances.map(b => ({
    asset: b.asset_type === "native" ? "XLM" : `${b.asset_code}:${b.asset_issuer}`,
    balance: b.balance,
  }));
}
