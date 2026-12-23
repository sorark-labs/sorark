#![no_std]
use soroban_sdk::{contract, contractimpl, Address, Env, String, Vec };

#[contract]
pub struct Sep40Oracle;

#[contractimpl]
impl Sep40Oracle {
    pub fn base(_env: Env) -> String { String::from_str(&_env, "USD") }
    pub fn assets(env: Env) -> Vec<String> { Vec::new(&env) }
    pub fn decimals(_env: Env) -> u32 { 7 }
    pub fn resolution(_env: Env) -> u32 { 10_000_000 }
    pub fn price(_env: Env, _asset: String) -> (i128, u64) { (0, 0) }
    pub fn lastprice(_env: Env, _asset: String) -> (i128, u64) { (0, 0) }
    pub fn set_price(env: Env, admin: Address, _asset: String, _price: i128, _timestamp: u64) { admin.require_auth(); env.storage().instance().extend_ttl(1, 10_000); }
    pub fn upgrade(env: Env, admin: Address, hash: soroban_sdk::BytesN<32>) { admin.require_auth(); env.deployer().update_current_contract_wasm(hash); }
}
