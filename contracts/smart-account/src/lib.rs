#![no_std]
//! Orbit Guard smart account (Soroban custom account, testnet).
//!
//! A session-key account for an AI agent: the owner anchors a spend
//! policy in the account contract itself, and `__check_auth` enforces
//! it on every authorization the agent key signs. The agent key can
//! therefore move funds only when ALL of the following hold:
//!
//! * the ed25519 signature over the host signature payload verifies
//!   against the stored agent public key;
//! * the session has not expired (`expiry`, unix seconds);
//! * every authorized context is a `transfer(from, to, amount)` call
//!   on the one configured token contract (the SAC), with
//!   `from == this account`;
//! * `to` is on the owner-managed merchant allowlist;
//! * `0 < amount <= per_tx_cap`, and the running total for the UTC
//!   day (from the ledger timestamp) plus this authorization stays
//!   within `daily_cap`. The day's spent total is recorded in
//!   persistent storage inside `__check_auth`, so the cap is enforced
//!   by the account itself — no co-signer, no off-chain policy server.
//!
//! Anything else (other contracts, other functions, contract
//! creation, unknown merchants, over-cap amounts, expired session,
//! wrong key) is rejected in auth, before any funds move.
//!
//! The owner (a classic Stellar account) manages the policy:
//! allowlist, caps, expiry, agent-key rotation/revocation.
use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractimpl, contracttype,
    crypto::Hash,
    symbol_short, Address, BytesN, Env, Symbol, TryFromVal, Vec,
};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    NotInitialized = 1,
    SessionExpired = 2,
    UnsupportedContext = 3,
    WrongToken = 4,
    WrongFunction = 5,
    WrongFrom = 6,
    MerchantNotAllowed = 7,
    InvalidAmount = 8,
    PerTxCapExceeded = 9,
    DailyCapExceeded = 10,
    BadArgs = 11,
    EmptyContexts = 12,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Owner,
    AgentPubKey,
    Token,
    PerTxCap,
    DailyCap,
    Expiry,
    Merchant(Address),
    /// Total authorized on a UTC day (unix timestamp / 86_400).
    Spent(u64),
}

const DAY_SECONDS: u64 = 86_400;
// Keep instance + policy entries alive well past the session.
const TTL_THRESHOLD: u32 = 100_000;
const TTL_EXTEND_TO: u32 = 500_000;

#[contract]
pub struct SmartAccount;

fn owner(env: &Env) -> Address {
    env.storage()
        .instance()
        .get(&DataKey::Owner)
        .expect("not initialized")
}

fn require_owner(env: &Env) {
    owner(env).require_auth();
}

fn bump_instance(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
}

#[contractimpl]
impl SmartAccount {
    /// Initialize the account atomically at deploy time.
    /// `agent_pubkey` is the raw 32-byte ed25519 public key of the
    /// agent session key; `token` is the only SAC this account may
    /// spend; caps are in token stroops; `expiry` is unix seconds.
    pub fn __constructor(
        env: Env,
        owner: Address,
        agent_pubkey: BytesN<32>,
        token: Address,
        per_tx_cap: i128,
        daily_cap: i128,
        expiry: u64,
    ) {
        assert!(per_tx_cap > 0, "per_tx_cap must be positive");
        assert!(daily_cap >= per_tx_cap, "daily_cap below per_tx_cap");
        let s = env.storage().instance();
        s.set(&DataKey::Owner, &owner);
        s.set(&DataKey::AgentPubKey, &agent_pubkey);
        s.set(&DataKey::Token, &token);
        s.set(&DataKey::PerTxCap, &per_tx_cap);
        s.set(&DataKey::DailyCap, &daily_cap);
        s.set(&DataKey::Expiry, &expiry);
        bump_instance(&env);
    }

    // ---- owner-only policy management ----

    pub fn set_merchant(env: Env, merchant: Address, allowed: bool) {
        require_owner(&env);
        env.storage()
            .persistent()
            .set(&DataKey::Merchant(merchant.clone()), &allowed);
        env.storage().persistent().extend_ttl(
            &DataKey::Merchant(merchant),
            TTL_THRESHOLD,
            TTL_EXTEND_TO,
        );
        bump_instance(&env);
    }

    pub fn set_caps(env: Env, per_tx_cap: i128, daily_cap: i128) {
        require_owner(&env);
        assert!(per_tx_cap > 0, "per_tx_cap must be positive");
        assert!(daily_cap >= per_tx_cap, "daily_cap below per_tx_cap");
        let s = env.storage().instance();
        s.set(&DataKey::PerTxCap, &per_tx_cap);
        s.set(&DataKey::DailyCap, &daily_cap);
        bump_instance(&env);
    }

    pub fn set_expiry(env: Env, expiry: u64) {
        require_owner(&env);
        env.storage().instance().set(&DataKey::Expiry, &expiry);
        bump_instance(&env);
    }

    /// Rotate (or revoke, by rotating to a key nobody holds) the
    /// agent session key. Owner-only.
    pub fn set_agent_pubkey(env: Env, agent_pubkey: BytesN<32>) {
        require_owner(&env);
        env.storage()
            .instance()
            .set(&DataKey::AgentPubKey, &agent_pubkey);
        bump_instance(&env);
    }

    // ---- public views ----

    pub fn owner(env: Env) -> Address {
        owner(&env)
    }

    pub fn token(env: Env) -> Address {
        env.storage().instance().get(&DataKey::Token).unwrap()
    }

    pub fn per_tx_cap(env: Env) -> i128 {
        env.storage().instance().get(&DataKey::PerTxCap).unwrap_or(0)
    }

    pub fn daily_cap(env: Env) -> i128 {
        env.storage().instance().get(&DataKey::DailyCap).unwrap_or(0)
    }

    pub fn expiry(env: Env) -> u64 {
        env.storage().instance().get(&DataKey::Expiry).unwrap_or(0)
    }

    pub fn is_merchant(env: Env, merchant: Address) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::Merchant(merchant))
            .unwrap_or(false)
    }

    pub fn spent_on(env: Env, day: u64) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::Spent(day))
            .unwrap_or(0)
    }

    pub fn spent_today(env: Env) -> i128 {
        let day = env.ledger().timestamp() / DAY_SECONDS;
        Self::spent_on(env, day)
    }
}

#[contractimpl]
impl CustomAccountInterface for SmartAccount {
    /// Raw 64-byte ed25519 signature by the agent session key over
    /// the host signature payload.
    type Signature = BytesN<64>;
    type Error = Error;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: BytesN<64>,
        auth_contexts: Vec<Context>,
    ) -> Result<(), Error> {
        let s = env.storage().instance();
        let agent_pubkey: BytesN<32> = s
            .get(&DataKey::AgentPubKey)
            .ok_or(Error::NotInitialized)?;
        let token: Address = s.get(&DataKey::Token).ok_or(Error::NotInitialized)?;
        let per_tx_cap: i128 = s.get(&DataKey::PerTxCap).ok_or(Error::NotInitialized)?;
        let daily_cap: i128 = s.get(&DataKey::DailyCap).ok_or(Error::NotInitialized)?;
        let expiry: u64 = s.get(&DataKey::Expiry).ok_or(Error::NotInitialized)?;

        // Session expiry first: a dead session authorizes nothing.
        if env.ledger().timestamp() > expiry {
            return Err(Error::SessionExpired);
        }

        // Signature: host panics (auth fails) if it does not verify
        // against the agent session key.
        env.crypto()
            .ed25519_verify(&agent_pubkey, &signature_payload.into(), &signature);

        if auth_contexts.is_empty() {
            return Err(Error::EmptyContexts);
        }

        let me = env.current_contract_address();
        let transfer = Symbol::new(&env, "transfer");
        let mut total: i128 = 0;

        for context in auth_contexts.iter() {
            let ctx = match context {
                Context::Contract(ctx) => ctx,
                Context::CreateContractHostFn(_)
                | Context::CreateContractWithCtorHostFn(_) => {
                    return Err(Error::UnsupportedContext)
                }
            };
            if ctx.contract != token {
                return Err(Error::WrongToken);
            }
            if ctx.fn_name != transfer {
                return Err(Error::WrongFunction);
            }
            if ctx.args.len() != 3 {
                return Err(Error::BadArgs);
            }
            let from = Address::try_from_val(&env, &ctx.args.get(0).unwrap())
                .map_err(|_| Error::BadArgs)?;
            let to = Address::try_from_val(&env, &ctx.args.get(1).unwrap())
                .map_err(|_| Error::BadArgs)?;
            let amount = i128::try_from_val(&env, &ctx.args.get(2).unwrap())
                .map_err(|_| Error::BadArgs)?;

            if from != me {
                return Err(Error::WrongFrom);
            }
            if amount <= 0 {
                return Err(Error::InvalidAmount);
            }
            if amount > per_tx_cap {
                return Err(Error::PerTxCapExceeded);
            }
            let allowed: bool = env
                .storage()
                .persistent()
                .get(&DataKey::Merchant(to.clone()))
                .unwrap_or(false);
            if !allowed {
                return Err(Error::MerchantNotAllowed);
            }
            total = total.checked_add(amount).ok_or(Error::InvalidAmount)?;
        }

        // Daily cap, keyed by UTC day from the ledger timestamp.
        let day = env.ledger().timestamp() / DAY_SECONDS;
        let spent: i128 = env
            .storage()
            .persistent()
            .get(&DataKey::Spent(day))
            .unwrap_or(0);
        if spent + total > daily_cap {
            return Err(Error::DailyCapExceeded);
        }
        env.storage()
            .persistent()
            .set(&DataKey::Spent(day), &(spent + total));
        env.storage()
            .persistent()
            .extend_ttl(&DataKey::Spent(day), TTL_THRESHOLD, TTL_EXTEND_TO);
        bump_instance(&env);
        env.events()
            .publish((symbol_short!("spend"),), (total, spent + total, day));
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use soroban_sdk::{
        auth::ContractContext,
        testutils::{Address as _, Ledger as _},
        vec, IntoVal,
    };

    const NOW: u64 = 1_800_000_000; // fixed ledger time for tests
    const PER_TX: i128 = 100;
    const DAILY: i128 = 150;

    struct Fixture {
        env: Env,
        account: Address,
        signing_key: SigningKey,
        token: Address,
        merchant: Address,
        stranger: Address,
    }

    fn setup(expiry: u64) -> Fixture {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_timestamp(NOW);
        let owner = Address::generate(&env);
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let pubkey = BytesN::from_array(&env, &signing_key.verifying_key().to_bytes());
        let token = Address::generate(&env);
        let account = env.register(
            SmartAccount,
            (owner, pubkey, token.clone(), PER_TX, DAILY, expiry),
        );
        let merchant = Address::generate(&env);
        let stranger = Address::generate(&env);
        let client = SmartAccountClient::new(&env, &account);
        client.set_merchant(&merchant, &true);
        Fixture {
            env,
            account,
            signing_key,
            token,
            merchant,
            stranger,
        }
    }

    fn transfer_ctx(f: &Fixture, token: &Address, to: &Address, amount: i128) -> Vec<Context> {
        vec![
            &f.env,
            Context::Contract(ContractContext {
                contract: token.clone(),
                fn_name: Symbol::new(&f.env, "transfer"),
                args: vec![
                    &f.env,
                    f.account.clone().into_val(&f.env),
                    to.clone().into_val(&f.env),
                    amount.into_val(&f.env),
                ],
            }),
        ]
    }

    fn check_auth(
        f: &Fixture,
        signer: &SigningKey,
        contexts: &Vec<Context>,
    ) -> Result<(), Result<Error, soroban_sdk::InvokeError>> {
        let payload = BytesN::from_array(&f.env, &[9; 32]);
        let signature = BytesN::from_array(&f.env, &signer.sign(&payload.to_array()).to_bytes());
        f.env.try_invoke_contract_check_auth::<Error>(
            &f.account,
            &payload,
            signature.into_val(&f.env),
            contexts,
        )
    }

    #[test]
    fn valid_transfer_authorized_and_spent_recorded() {
        let f = setup(NOW + 3600);
        let ctx = transfer_ctx(&f, &f.token.clone(), &f.merchant.clone(), 60);
        assert_eq!(check_auth(&f, &f.signing_key, &ctx), Ok(()));
        let client = SmartAccountClient::new(&f.env, &f.account);
        assert_eq!(client.spent_today(), 60);
    }

    #[test]
    fn over_per_tx_cap_rejected() {
        let f = setup(NOW + 3600);
        let ctx = transfer_ctx(&f, &f.token.clone(), &f.merchant.clone(), PER_TX + 1);
        assert_eq!(
            check_auth(&f, &f.signing_key, &ctx),
            Err(Ok(Error::PerTxCapExceeded))
        );
    }

    #[test]
    fn daily_cap_enforced_across_authorizations() {
        let f = setup(NOW + 3600);
        let ctx = transfer_ctx(&f, &f.token.clone(), &f.merchant.clone(), 100);
        assert_eq!(check_auth(&f, &f.signing_key, &ctx), Ok(()));
        // 100 spent; another 100 would exceed the 150 daily cap.
        assert_eq!(
            check_auth(&f, &f.signing_key, &ctx),
            Err(Ok(Error::DailyCapExceeded))
        );
        // 50 more fits exactly.
        let ctx50 = transfer_ctx(&f, &f.token.clone(), &f.merchant.clone(), 50);
        assert_eq!(check_auth(&f, &f.signing_key, &ctx50), Ok(()));
        let client = SmartAccountClient::new(&f.env, &f.account);
        assert_eq!(client.spent_today(), DAILY);
    }

    #[test]
    fn unknown_merchant_rejected() {
        let f = setup(NOW + 3600);
        let ctx = transfer_ctx(&f, &f.token.clone(), &f.stranger.clone(), 10);
        assert_eq!(
            check_auth(&f, &f.signing_key, &ctx),
            Err(Ok(Error::MerchantNotAllowed))
        );
    }

    #[test]
    fn wrong_signer_rejected() {
        let f = setup(NOW + 3600);
        let attacker = SigningKey::from_bytes(&[8; 32]);
        let ctx = transfer_ctx(&f, &f.token.clone(), &f.merchant.clone(), 10);
        // ed25519_verify panics in the host on a bad signature.
        assert!(check_auth(&f, &attacker, &ctx).is_err());
    }

    #[test]
    fn expired_session_rejected() {
        let f = setup(NOW - 1);
        let ctx = transfer_ctx(&f, &f.token.clone(), &f.merchant.clone(), 10);
        assert_eq!(
            check_auth(&f, &f.signing_key, &ctx),
            Err(Ok(Error::SessionExpired))
        );
    }

    #[test]
    fn wrong_token_and_wrong_function_rejected() {
        let f = setup(NOW + 3600);
        let other_token = Address::generate(&f.env);
        let ctx = transfer_ctx(&f, &other_token, &f.merchant.clone(), 10);
        assert_eq!(
            check_auth(&f, &f.signing_key, &ctx),
            Err(Ok(Error::WrongToken))
        );

        let approve_ctx = vec![
            &f.env,
            Context::Contract(ContractContext {
                contract: f.token.clone(),
                fn_name: Symbol::new(&f.env, "approve"),
                args: vec![
                    &f.env,
                    f.account.clone().into_val(&f.env),
                    f.merchant.clone().into_val(&f.env),
                    10_i128.into_val(&f.env),
                ],
            }),
        ];
        assert_eq!(
            check_auth(&f, &f.signing_key, &approve_ctx),
            Err(Ok(Error::WrongFunction))
        );
    }

    #[test]
    fn new_day_resets_daily_spent() {
        let f = setup(NOW + 3 * DAY_SECONDS);
        let ctx = transfer_ctx(&f, &f.token.clone(), &f.merchant.clone(), 100);
        assert_eq!(check_auth(&f, &f.signing_key, &ctx), Ok(()));
        f.env.ledger().set_timestamp(NOW + DAY_SECONDS);
        // Next UTC day: full daily budget available again.
        assert_eq!(check_auth(&f, &f.signing_key, &ctx), Ok(()));
        let client = SmartAccountClient::new(&f.env, &f.account);
        assert_eq!(client.spent_today(), 100);
    }
}
