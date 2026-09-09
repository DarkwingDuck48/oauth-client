use clap::Parser;
use log::{max_level, set_max_level, LevelFilter};
use std::env;

mod oauth_lib;
use oauth_lib::make_oauth_request;

#[derive(Parser)]
#[command(version, about)]
struct Args {
    #[arg(long = "consumer-key", required = true)]
    consumer_key: String,

    #[arg(long = "consumer-secret", required = true)]
    consumer_secret: String,

    #[arg(long = "token-key", required = true)]
    token_key: String,

    #[arg(long = "token-secret", required = true)]
    token_secret: String,

    #[arg(short = 'r', long = "realm", required = true)]
    realm: String,

    #[arg(short = 'u', long = "url", required = true)]
    url: String,

    #[arg(short = 'm', long = "method", default_value = "GET")]
    method: String,

    /// POST body as JSON string (e.g. '{"key":"value"}')
    #[arg(long = "data", default_value = "")]
    data: String,

    #[arg(long = "timeout", default_value = "30")]
    timeout: u64,

    #[arg(long = "debug", short = 'd', default_value = "false")]
    debug: bool,
}

#[cfg(test)]
mod tests;

// Create log file
fn create_log_file(is_debug: &bool) {
    let mut log_path = env::current_exe().unwrap();
    log_path.pop();
    log_path.push("oauth_client.log");
    match is_debug {
        true => set_max_level(LevelFilter::Debug),
        false => set_max_level(LevelFilter::Info),
    }
    simple_logging::log_to_file(log_path, max_level())
        .expect("Can't create log file with provided log path");
}

fn main() {
    let args = Args::parse();

    create_log_file(&args.debug);

    match make_request(&args) {
        Ok(response) => {
            log::info!("Success!");
            println!("{}", response);
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            log::error!("Error: {}", e);
            std::process::exit(1);
        }
    }
}

fn make_request(args: &Args) -> Result<String, Box<dyn std::error::Error>> {
    // Normalize HTTP method to uppercase for OAuth signature base string
    let method = args.method.to_uppercase();

    // Build OAuth header
    // JSON body is NOT included in OAuth signature per RFC 5849 (only
    // application/x-www-form-urlencoded parameters are included)
    let auth_header = make_oauth_request(
        &method,
        &args.consumer_key,
        &args.consumer_secret,
        &args.token_key,
        &args.token_secret,
        &args.realm,
        &args.url,
        None,
    )?;

    // Make HTTP request
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(args.timeout))
        .build()?;

    log::info!("Sending {} request to: {}", method, &args.url);
    let response = match method.as_str() {
        "GET" => client
            .get(&args.url)
            .header("Authorization", &auth_header)
            .header("User-Agent", "Rust-OAuth-Client/1.0")
            .send()?,
        "POST" => {
            // Default to empty JSON object if no --data provided
            let body = if args.data.is_empty() {
                String::from("{}")
            } else {
                args.data.clone()
            };
            client
                .post(&args.url)
                .header("Authorization", &auth_header)
                .header("User-Agent", "Rust-OAuth-Client/1.0")
                .header("Accept", "application/json")
                .header("Content-Type", "application/json")
                .body(body)
                .send()?
        }
        _ => return Err("Unsupported method".into()),
    };

    log::info!("Status: {}", response.status());

    if !response.status().is_success() {
        let error_body = response.text().unwrap_or_default();
        return Err(format!("HTTP error: {}", error_body).into());
    }

    let body = response.text()?;
    Ok(body)
}
