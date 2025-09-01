# Simple OAuth client

Basic implementation of OAuth sign for web request to Oracle NetSuite written in Rust.

## Usage example

Simple example of usage:

```bash
oauth-client --consumer-key "your_consumer_key" --consumer-secret "your_consumer_secret" --token-secret "token_secret" --realm "realm_name" --url "url_with_params"
```

In addition you could specify method and timeout values for request.


# Next steps
- [ ] All params could be find in env variables
- [ ] OAuth2.0 implementation