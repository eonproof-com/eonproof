//! The Eonproof desktop wallet: a window on `eonproof-wallet-core`.
//!
//! The interface (a web view) can only call the commands in this file. It
//! never receives a key, cannot read files, and cannot reach the network. It
//! does see the password while the user types it, and hands it over once per
//! unlock.

use eonproof_wallet_core as core;
use eonproof_wallet_core::*;
use tauri::{Manager, State};

#[tauri::command(async)]
fn schemes() -> Vec<SchemeInfo> {
    core::schemes()
}

/// Where wallet files are kept, so the user can back them up.
#[tauri::command(async)]
fn wallet_folder(app: State<'_, App>) -> String {
    core::wallet_folder(&app)
}

/// Says whether text is a well-formed address (prefix, length and checksum).
#[tauri::command(async)]
fn check_address(address: String) -> bool {
    core::check_address(address)
}

#[tauri::command(async)]
fn list_wallets(app: State<'_, App>) -> Reply<Vec<WalletEntry>> {
    list_wallets_impl(&app)
}

#[tauri::command(async)]
fn create_wallet(app: State<'_, App>, name: String, password: String, scheme: String) -> Reply<Session> {
    create_wallet_impl(&app, name, password, scheme)
}

#[tauri::command(async)]
fn unlock(app: State<'_, App>, name: String, password: String) -> Reply<Session> {
    unlock_impl(&app, name, password)
}

#[tauri::command(async)]
fn accounts(app: State<'_, App>) -> Reply<Vec<AccountEntry>> {
    accounts_impl(&app)
}

#[tauri::command(async)]
fn switch_account(app: State<'_, App>, name: String) -> Reply<Session> {
    switch_account_impl(&app, name)
}

#[tauri::command(async)]
fn add_account(app: State<'_, App>, name: String, password: String) -> Reply<Session> {
    add_account_impl(&app, name, password)
}

#[tauri::command(async)]
fn find_accounts(app: State<'_, App>, password: String) -> Reply<Vec<String>> {
    find_accounts_impl(&app, password)
}

#[tauri::command(async)]
fn rename_wallet(app: State<'_, App>, name: String) -> Reply<Session> {
    rename_wallet_impl(&app, name)
}

/// Removes the open wallet from this computer, for its password.
#[tauri::command(async)]
fn remove_wallet(app: State<'_, App>, password: String, name: Option<String>) -> Reply<()> {
    remove_wallet_impl(&app, password, name.unwrap_or_default())
}

#[tauri::command(async)]
fn lock_wallet(app: State<'_, App>) -> Reply<()> {
    lock_wallet_impl(&app)
}

#[tauri::command(async)]
fn session(app: State<'_, App>) -> Reply<Option<Session>> {
    session_impl(&app)
}

#[tauri::command(async)]
fn activity(app: State<'_, App>) -> Reply<()> {
    activity_impl(&app)
}

#[tauri::command(async)]
fn get_settings(app: State<'_, App>) -> Reply<Settings> {
    get_settings_impl(&app)
}

#[tauri::command(async)]
fn set_settings(app: State<'_, App>, node: String, explorer: String, builtin_node: bool, light: Option<bool>) -> Reply<Settings> {
    set_settings_impl(&app, node, explorer, builtin_node, light.unwrap_or(false))
}

/// Sets the servers light mode asks; none means the network's public server.
#[tauri::command(async)]
fn set_light_servers(app: State<'_, App>, servers: Vec<String>) -> Reply<Settings> {
    set_light_servers_impl(&app, servers)
}

// The address book: see `eonproof_wallet_core::contacts`.

#[tauri::command(async)]
fn contacts(app: State<'_, App>) -> Reply<Vec<Contact>> {
    contacts_impl(&app)
}

#[tauri::command(async)]
fn contact_save(app: State<'_, App>, name: String, address: String) -> Reply<Vec<Contact>> {
    contact_save_impl(&app, name, address)
}

#[tauri::command(async)]
fn contact_remove(app: State<'_, App>, address: String) -> Reply<Vec<Contact>> {
    contact_remove_impl(&app, address)
}

// Shared accounts: see `eonproof_wallet_core::shared`.

#[tauri::command(async)]
fn my_public_key(app: State<'_, App>) -> Reply<String> {
    my_public_key_impl(&app)
}

#[tauri::command(async)]
fn shared_preview(app: State<'_, App>, threshold: usize, keys: Vec<String>) -> Reply<SharedAccount> {
    shared_preview_impl(&app, threshold, keys)
}

#[tauri::command(async)]
fn shared_add(app: State<'_, App>, name: String, threshold: usize, keys: Vec<String>) -> Reply<SharedAccount> {
    shared_add_impl(&app, name, threshold, keys)
}

#[tauri::command(async)]
fn shared_list(app: State<'_, App>) -> Reply<Vec<SharedAccount>> {
    shared_list_impl(&app)
}

#[tauri::command(async)]
fn shared_remove(app: State<'_, App>, name: String) -> Reply<()> {
    shared_remove_impl(&app, name)
}

#[tauri::command(async)]
fn shared_status(app: State<'_, App>, name: String) -> Reply<SharedStatus> {
    shared_status_impl(&app, name)
}

#[tauri::command(async)]
fn shared_prepare(app: State<'_, App>, name: String, to: String, amount: String, memo: Option<String>) -> Reply<RequestView> {
    shared_prepare_impl(&app, name, to, amount, memo.unwrap_or_default())
}

#[tauri::command(async)]
fn request_view(app: State<'_, App>, text: String) -> Reply<RequestView> {
    request_view_impl(&app, text)
}

#[tauri::command(async)]
fn sign_message(app: State<'_, App>, message: String, password: String) -> Reply<String> {
    sign_message_impl(&app, message, password)
}

#[tauri::command(async)]
fn verify_message(app: State<'_, App>, text: String) -> Reply<MessageCheck> {
    verify_message_impl(&app, text)
}

#[tauri::command(async)]
fn lookup_name(app: State<'_, App>, name: String) -> Reply<NameView> {
    lookup_name_impl(&app, name)
}

#[tauri::command(async)]
fn resolve_recipient(app: State<'_, App>, text: String) -> Reply<Recipient> {
    resolve_recipient_impl(&app, text)
}

#[tauri::command(async)]
fn names(app: State<'_, App>) -> Reply<Names> {
    names_impl(&app)
}

#[tauri::command(async)]
fn register_name(app: State<'_, App>, name: String, price: String) -> Reply<Names> {
    register_name_impl(&app, name, price)
}

#[tauri::command(async)]
fn renew_name(app: State<'_, App>, name: String, price: String) -> Reply<Sent> {
    renew_name_impl(&app, name, price)
}

#[tauri::command(async)]
fn give_name(app: State<'_, App>, name: String, to: String, password: String) -> Reply<Sent> {
    give_name_impl(&app, name, to, password)
}

#[tauri::command(async)]
fn request_sign(app: State<'_, App>, text: String, password: String) -> Reply<RequestView> {
    request_sign_impl(&app, text, password)
}

#[tauri::command(async)]
fn request_send(app: State<'_, App>, text: String) -> Reply<Sent> {
    request_send_impl(&app, text)
}

/// Opens a page of the public explorer in the computer's web browser.
#[tauri::command(async)]
fn open_explorer(app: State<'_, App>, what: String, id: String) -> Reply<()> {
    let url = explorer_page(&app, &what, &id)?;
    let mut command = if cfg!(target_os = "macos") {
        std::process::Command::new("open")
    } else if cfg!(target_os = "windows") {
        let mut command = std::process::Command::new("rundll32");
        command.arg("url.dll,FileProtocolHandler");
        command
    } else {
        std::process::Command::new("xdg-open")
    };
    command.arg(&url).spawn().map(|_| ()).map_err(|_| format!("Could not open the web browser. The page is {url}"))
}

#[tauri::command(async)]
fn mining_status(app: State<'_, App>) -> Reply<MiningView> {
    mining_status_impl(&app)
}

#[tauri::command(async)]
fn start_mining(app: State<'_, App>, cpu: bool, gpu: bool, threads: usize, pool: Option<String>) -> Reply<()> {
    start_mining_impl(&app, cpu, gpu, threads, pool.as_deref().unwrap_or(""))
}

#[tauri::command(async)]
fn stop_mining(app: State<'_, App>) -> Reply<()> {
    stop_mining_impl(&app)
}

#[tauri::command(async)]
fn forget_network(app: State<'_, App>) -> Reply<Settings> {
    forget_network_impl(&app)
}

#[tauri::command(async)]
fn list_networks(app: State<'_, App>) -> Reply<Vec<NetworkChoice>> {
    networks_impl(&app)
}

#[tauri::command(async)]
fn switch_network(app: State<'_, App>, name: String) -> Reply<Settings> {
    core::switch_network(&app, &name)
}

#[tauri::command(async)]
fn overview(app: State<'_, App>) -> Reply<Overview> {
    overview_impl(&app)
}

#[tauri::command(async)]
fn quote_payment(app: State<'_, App>, to: String, amount: String, memo: Option<String>) -> Reply<Quote> {
    quote_payment_with(&app, &to, &amount, memo.as_deref().unwrap_or(""))
}

#[tauri::command(async)]
fn send_payment(app: State<'_, App>, to: String, amount: String, fee: String, memo: Option<String>) -> Reply<Sent> {
    send_payment_with(&app, &to, &amount, memo.as_deref().unwrap_or(""), &fee)
}

#[tauri::command(async)]
fn waiting(app: State<'_, App>) -> Reply<Vec<WaitingPayment>> {
    waiting_impl(&app)
}

#[tauri::command(async)]
fn replace_quote(app: State<'_, App>, id: String, cancel: bool, fee: Option<String>) -> Reply<ReplaceQuote> {
    replace_quote_impl(&app, id, cancel, fee.unwrap_or_default())
}

#[tauri::command(async)]
fn replace_send(app: State<'_, App>, id: String, cancel: bool, fee: String) -> Reply<Sent> {
    replace_send_impl(&app, id, cancel, fee)
}

#[tauri::command(async)]
fn recovery_candidates(app: State<'_, App>, phrase: String) -> Reply<Vec<Candidate>> {
    recovery_candidates_impl(&app, phrase)
}

#[tauri::command(async)]
fn recover_wallet(app: State<'_, App>, name: String, phrase: String, password: String, scheme: String) -> Reply<Session> {
    recover_wallet_impl(&app, name, phrase, password, scheme)
}

#[tauri::command(async)]
fn reveal_phrase(app: State<'_, App>, password: String) -> Reply<String> {
    reveal_phrase_impl(&app, password)
}

#[tauri::command(async)]
fn quote_key_change(app: State<'_, App>, scheme: String) -> Reply<KeyChangeQuote> {
    quote_key_change_impl(&app, scheme)
}

#[tauri::command(async)]
fn change_key(app: State<'_, App>, scheme: String, password: String, fee: String) -> Reply<Sent> {
    change_key_impl(&app, scheme, password, fee)
}

pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            app.manage(App::open(app.path().app_data_dir()?)?);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            schemes,
            list_wallets,
            wallet_folder,
            create_wallet,
            unlock,
            lock_wallet,
            accounts,
            switch_account,
            add_account,
            find_accounts,
            rename_wallet,
            remove_wallet,
            session,
            activity,
            get_settings,
            set_settings,
            set_light_servers,
            my_public_key,
            contacts,
            contact_save,
            contact_remove,
            shared_preview,
            shared_add,
            shared_list,
            shared_remove,
            shared_status,
            shared_prepare,
            request_view,
            request_sign,
            sign_message,
            verify_message,
            lookup_name,
            resolve_recipient,
            names,
            register_name,
            renew_name,
            give_name,
            request_send,
            open_explorer,
            mining_status,
            start_mining,
            stop_mining,
            forget_network,
            list_networks,
            switch_network,
            check_address,
            overview,
            quote_payment,
            send_payment,
            waiting,
            replace_quote,
            replace_send,
            quote_key_change,
            change_key,
            recovery_candidates,
            recover_wallet,
            reveal_phrase,
        ])
        .run(tauri::generate_context!())
        .expect("error while running the Eonproof wallet");
}

