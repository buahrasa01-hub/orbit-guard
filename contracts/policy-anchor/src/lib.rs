#![no_std]
//! Orbit Guard policy anchor (Soroban, testnet).
//!
//! On-chain companion to the classic 2-of-2 multisig firewall: the owner
//! anchors the spend policy (daily limit + merchant allowlist) in this
//! contract, and every agent spend is authorized against it on-chain.
//! `authorize_spend` enforces the daily cap in contract storage and emits
//! an event, so the policy itself — not just the payment — is auditable
//! on-chain. Full smart-account (__check_auth) delegation is the next
//! step; see docs/SOROBAN.md.
use soroban_sdk::{contract, contractimpl, contracttype, symbol_short, Address, Env};

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Owner,
    DailyLimit,
    Merchant(Address),
    Spent(u64),
}

#[contract]
pub struct PolicyAnchor;

#[contractimpl]
impl PolicyAnchor {
    pub fn initialize(env: Env, owner: Address, daily_limit: i128) {
        if env.storage().instance().has(&DataKey::Owner) {
            panic!("already initialized");
        }
        env.storage().instance().set(&DataKey::Owner, &owner);
        env.storage()
            .instance()
            .set(&DataKey::DailyLimit, &daily_limit);
    }

    pub fn set_merchant(env: Env, merchant: Address, allowed: bool) {
        let owner: Address = env.storage().instance().get(&DataKey::Owner).unwrap();
        owner.require_auth();
        env.storage()
            .persistent()
            .set(&DataKey::Merchant(merchant), &allowed);
    }

    pub fn set_daily_limit(env: Env, daily_limit: i128) {
        let owner: Address = env.storage().instance().get(&DataKey::Owner).unwrap();
        owner.require_auth();
        env.storage()
            .instance()
            .set(&DataKey::DailyLimit, &daily_limit);
    }

    /// Authorize one agent spend against the anchored policy.
    /// Returns true and records the spend when the merchant is
    /// allowlisted and the daily cap still has room; panics otherwise,
    /// so a rejected authorization can never be recorded as approved.
    pub fn authorize_spend(
        env: Env,
        agent: Address,
        merchant: Address,
        amount: i128,
        day: u64,
    ) -> bool {
        agent.require_auth();
        if amount <= 0 {
            panic!("amount must be positive");
        }
        let allowed: bool = env
            .storage()
            .persistent()
            .get(&DataKey::Merchant(merchant.clone()))
            .unwrap_or(false);
        if !allowed {
            panic!("merchant not allowlisted");
        }
        let limit: i128 = env.storage().instance().get(&DataKey::DailyLimit).unwrap();
        let spent: i128 = env
            .storage()
            .persistent()
            .get(&DataKey::Spent(day))
            .unwrap_or(0);
        if spent + amount > limit {
            panic!("daily limit exceeded");
        }
        env.storage()
            .persistent()
            .set(&DataKey::Spent(day), &(spent + amount));
        env.events()
            .publish((symbol_short!("spend"), agent, merchant), amount);
        true
    }

    pub fn spent(env: Env, day: u64) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::Spent(day))
            .unwrap_or(0)
    }

    pub fn daily_limit(env: Env) -> i128 {
        env.storage().instance().get(&DataKey::DailyLimit).unwrap_or(0)
    }

    pub fn is_merchant(env: Env, merchant: Address) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::Merchant(merchant))
            .unwrap_or(false)
    }
}
