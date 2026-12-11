//! The wallet by name: one function that takes a command and its arguments
//! as JSON and answers in JSON.
//!
//! A shell that cannot call Rust functions directly (a phone app written in
//! another language, say) passes text across its boundary and gets text
//! back. The commands and their arguments are the ones the desktop wallet's
//! interface uses, so an interface written for one shell works on another.

use crate::*;
use serde_json::{Value, json};

fn text(args: &Value, name: &str) -> Reply<String> {
    args[name].as_str().map(str::to_string).ok_or_else(|| format!("'{name}' is missing"))
}

/// A text argument that may be left out.
fn optional(args: &Value, name: &str) -> String {
    args[name].as_str().unwrap_or_default().to_string()
}

fn answer<T: serde::Serialize>(value: Reply<T>) -> Reply<Value> {
    serde_json::to_value(value?).map_err(|e| e.to_string())
}

/// Runs one command. An unknown command is an error, never a no-op.
pub fn call(app: &App, command: &str, args: &Value) -> Reply<Value> {
    match command {
        "schemes" => answer(Ok(schemes())),
        "list_wallets" => answer(list_wallets_impl(app)),
        "wallet_folder" => Ok(json!(wallet_folder(app))),
        "check_address" => Ok(json!(check_address(text(args, "address")?))),
        "create_wallet" => answer(create_wallet_impl(app, text(args, "name")?, text(args, "password")?, text(args, "scheme")?)),
        "recovery_candidates" => answer(recovery_candidates_impl(app, text(args, "phrase")?)),
        "recover_wallet" => {
            answer(recover_wallet_impl(app, text(args, "name")?, text(args, "phrase")?, text(args, "password")?, text(args, "scheme")?))
        }
        "reveal_phrase" => answer(reveal_phrase_impl(app, text(args, "password")?)),
        "unlock" => answer(unlock_impl(app, text(args, "name")?, text(args, "password")?)),
        "lock_wallet" => answer(lock_wallet_impl(app)),
        "accounts" => answer(accounts_impl(app)),
        "switch_account" => answer(switch_account_impl(app, text(args, "name")?)),
        "add_account" => answer(add_account_impl(app, text(args, "name")?, text(args, "password")?)),
        "find_accounts" => answer(find_accounts_impl(app, text(args, "password")?)),
        "rename_wallet" => answer(rename_wallet_impl(app, text(args, "name")?)),
        "remove_wallet" => answer(remove_wallet_impl(app, text(args, "password")?, optional(args, "name"))),
        "session" => answer(session_impl(app)),
        "activity" => answer(activity_impl(app)),
        "get_settings" => answer(get_settings_impl(app)),
        "set_settings" => answer(set_settings_impl(
            app,
            text(args, "node")?,
            optional(args, "explorer"),
            args["builtinNode"].as_bool().unwrap_or(true),
            args["light"].as_bool().unwrap_or(false),
        )),
        "set_light_servers" => {
            let servers = args["servers"].as_array().map(|list| list.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default();
            answer(set_light_servers_impl(app, servers))
        }
        "my_public_key" => answer(my_public_key_impl(app)),
        "shared_preview" => answer(shared_preview_impl(app, args["threshold"].as_u64().unwrap_or(0) as usize, strings(args, "keys"))),
        "shared_add" => answer(shared_add_impl(app, text(args, "name")?, args["threshold"].as_u64().unwrap_or(0) as usize, strings(args, "keys"))),
        "arrivals" => answer(arrivals_impl(app, text(args, "address")?, args["after"].as_u64().unwrap_or(0))),
        "contacts" => answer(contacts_impl(app)),
        "contact_save" => answer(contact_save_impl(app, text(args, "name")?, text(args, "address")?)),
        "contact_remove" => answer(contact_remove_impl(app, text(args, "address")?)),
        "shared_list" => answer(shared_list_impl(app)),
        "shared_remove" => answer(shared_remove_impl(app, text(args, "name")?)),
        "shared_status" => answer(shared_status_impl(app, text(args, "name")?)),
        "shared_prepare" => answer(shared_prepare_impl(app, text(args, "name")?, text(args, "to")?, text(args, "amount")?, optional(args, "memo"))),
        "request_view" => answer(request_view_impl(app, text(args, "text")?)),
        "request_sign" => answer(request_sign_impl(app, text(args, "text")?, text(args, "password")?)),
        "sign_message" => answer(sign_message_impl(app, text(args, "message")?, text(args, "password")?)),
        "verify_message" => answer(verify_message_impl(app, text(args, "text")?)),
        "lookup_name" => answer(lookup_name_impl(app, text(args, "name")?)),
        "resolve_recipient" => answer(resolve_recipient_impl(app, text(args, "text")?)),
        "names" => answer(names_impl(app)),
        "register_name" => answer(register_name_impl(app, text(args, "name")?, text(args, "price")?)),
        "cancel_name_registration" => answer(cancel_name_registration_impl(app)),
        "renew_name" => answer(renew_name_impl(app, text(args, "name")?, text(args, "price")?)),
        "give_name" => answer(give_name_impl(app, text(args, "name")?, text(args, "to")?, text(args, "password")?)),
        "request_send" => answer(request_send_impl(app, text(args, "text")?)),
        "list_networks" => answer(networks_impl(app)),
        "switch_network" => answer(switch_network(app, &text(args, "name")?)),
        "forget_network" => answer(forget_network_impl(app)),
        "overview" => answer(overview_impl(app)),
        "quote_payment" => answer(quote_payment_with(app, &text(args, "to")?, &text(args, "amount")?, &optional(args, "memo"))),
        "send_payment" => {
            answer(send_payment_with(app, &text(args, "to")?, &text(args, "amount")?, &optional(args, "memo"), &text(args, "fee")?))
        }
        "waiting" => answer(waiting_impl(app)),
        "replace_quote" => answer(replace_quote_impl(app, text(args, "id")?, args["cancel"].as_bool().unwrap_or(false), optional(args, "fee"))),
        "replace_send" => answer(replace_send_impl(app, text(args, "id")?, args["cancel"].as_bool().unwrap_or(false), text(args, "fee")?)),
        "quote_key_change" => answer(quote_key_change_impl(app, text(args, "scheme")?)),
        "change_key" => answer(change_key_impl(app, text(args, "scheme")?, text(args, "password")?, text(args, "fee")?)),
        "explorer_page" => answer(explorer_page(app, &text(args, "what")?, &text(args, "id")?)),
        "mining_status" => answer(mining_status_impl(app)),
        "start_mining" => answer(start_mining_impl(
            app,
            args["cpu"].as_bool().unwrap_or(false),
            args["gpu"].as_bool().unwrap_or(false),
            args["threads"].as_u64().unwrap_or(0) as usize,
            args["pool"].as_str().unwrap_or(""),
        )),
        "stop_mining" => answer(stop_mining_impl(app)),
        _ => Err(format!("There is no command '{command}'.")),
    }
}

/// The same, text in and text out: `{"ok": ...}` or `{"error": "..."}`.
/// Arguments that are not JSON are an error like any other.
pub fn call_text(app: &App, command: &str, args: &str) -> String {
    let outcome = serde_json::from_str::<Value>(if args.trim().is_empty() { "{}" } else { args })
        .map_err(|_| "The arguments are not valid JSON.".to_string())
        .and_then(|args| call(app, command, &args));
    match outcome {
        Ok(value) => json!({ "ok": value }),
        Err(problem) => json!({ "error": problem }),
    }
    .to_string()
}

/// A list of text under `name`; anything else in it is left out.
fn strings(args: &Value, name: &str) -> Vec<String> {
    args[name].as_array().map(|list| list.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default()
}
