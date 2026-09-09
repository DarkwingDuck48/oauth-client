/// Implementation of OAuth1.0a authorization
/// NetSuite encoding must be HMAC-SHA256
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hmac::{Hmac, Mac};
use percent_encoding::{percent_encode, AsciiSet, NON_ALPHANUMERIC};
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

type HmacSha256 = Hmac<Sha256>;

/// According to OAuth1.0 specification - <https://datatracker.ietf.org/doc/html/rfc5849#section-3.6>
///
/// Exclude chars '-' , '.', '_', '~' from encode set
fn percent_encode_value(value: &str) -> String {
    const FRAGMENT: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    percent_encode(value.as_bytes(), FRAGMENT).to_string()
}

/// Generate some random string from letters and digits
fn generate_nonce() -> String {
    use rand::Rng;

    let mut rng = rand::rng();
    let charset: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    (0..11)
        .map(|_| {
            let idx = rng.random_range(0..charset.len());
            charset[idx] as char
        })
        .collect()
}

fn generate_timestamp() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string()
}

fn generate_signature(
    method: &str,
    url: &str,
    consumer_secret: &str,
    token_secret: &str,
    oauth_params: &[(String, String)],
    post_body_params: Option<&[(String, String)]>,
) -> Result<String, Box<dyn std::error::Error>> {
    // Parse URL to get base URL without query params
    let parsed_url = Url::parse(url)?;
    let base_url = format!(
        "{}://{}{}",
        parsed_url.scheme(),
        parsed_url.host_str().unwrap_or(""),
        parsed_url.path()
    );

    // Collect all parameters (query params + oauth params + optional post body params)
    let mut all_params: Vec<(String, String)> = Vec::new();

    // Add query parameters
    if let Some(query) = parsed_url.query() {
        for (key, value) in form_urlencoded::parse(query.as_bytes()) {
            all_params.push((String::from(key), percent_encode_value(&value)));
        }
    }

    // Add POST body parameters (only for application/x-www-form-urlencoded)
    if let Some(body_params) = post_body_params {
        for (key, value) in body_params {
            all_params.push((String::from(key), percent_encode_value(value)));
        }
    }

    // Add OAuth parameters
    for (key, value) in oauth_params {
        all_params.push((String::from(key), percent_encode_value(value)));
    }

    // Sort parameters alphabetically by key, then by value
    all_params.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    // Create parameter string
    let param_string = all_params
        .iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<String>>()
        .join("&");

    // Create signature base string
    let base_string = format!(
        "{}&{}&{}",
        percent_encode_value(method),
        percent_encode_value(&base_url),
        percent_encode_value(&param_string)
    );

    log::debug!("Base string for signature: {}", base_string);
    eprintln!("[DEBUG] Signature base string:\n{}", base_string);

    // Create signing key
    let signing_key = format!(
        "{}&{}",
        percent_encode_value(consumer_secret),
        percent_encode_value(token_secret)
    );

    log::debug!("Signing key: {}", signing_key);

    // Generate HMAC-SHA256 signature
    let mut mac = HmacSha256::new_from_slice(signing_key.as_bytes())?;
    mac.update(base_string.as_bytes());
    let result = mac.finalize();
    let signature_bytes = result.into_bytes();

    // Base64 encode the signature
    let signature = STANDARD.encode(signature_bytes);
    Ok(percent_encode_value(&signature))
}

pub fn make_oauth_request(
    method: &str,
    consumer_key: &str,
    consumer_secret: &str,
    token_key: &str,
    token_secret: &str,
    realm: &str,
    url: &str,
    post_body_params: Option<&[(String, String)]>,
) -> Result<String, Box<dyn std::error::Error>> {
    let timestamp = generate_timestamp();
    let nonce = generate_nonce();

    // OAuth parameters
    let oauth_params = vec![
        ("oauth_consumer_key".to_string(), consumer_key.to_string()),
        ("oauth_token".to_string(), token_key.to_string()),
        (
            "oauth_signature_method".to_string(),
            "HMAC-SHA256".to_string(),
        ),
        ("oauth_timestamp".to_string(), timestamp),
        ("oauth_nonce".to_string(), nonce),
        ("oauth_version".to_string(), "1.0".to_string()),
    ];

    // Generate signature
    let signature = generate_signature(
        method,
        url,
        consumer_secret,
        token_secret,
        &oauth_params,
        post_body_params,
    )?;

    log::debug!("Generated signature: {}", signature);

    // Build Authorization header
    // realm value should NOT be percent-encoded per NetSuite TBA convention
    let mut auth_header = format!("OAuth realm=\"{}\"", realm);

    for (key, value) in &oauth_params {
        auth_header.push_str(&format!(
            ", {}=\"{}\"",
            percent_encode_value(key),
            percent_encode_value(value)
        ));
    }

    auth_header.push_str(&format!(", oauth_signature=\"{}\"", signature));

    log::debug!("Full Authorization Header:\n{}", auth_header);
    eprintln!("[DEBUG] Authorization header:\n{}", auth_header);

    Ok(auth_header)
}
