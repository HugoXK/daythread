# OAuth token binding and DPoP-Nonce challenges

Daythread binds OAuth tokens to the device key used for DPoP proofs (RFC 9449).
`oauth.<provider>.token_binding` selects `device` (the default) or `dpop`; with
`dpop`, token requests (authorization-code exchange and refresh) carry a signed
`DPoP` proof with `typ=dpop+jwt`, `alg=ES256`, and the public `jwk`. Token
storage records the device thumbprint as `binding` and whether the token uses
`dpop` or `device` as `binding_kind`; a token whose binding does not match the
current device key is refused instead of being used. Resource requests with a
DPoP-bound token send `Authorization: DPoP <token>` and a proof that includes
the access-token hash in `ath`.

## DPoP-Nonce challenge retry

Some providers or gateways reject the first token-endpoint proof with HTTP 400
`{"error": "use_dpop_nonce"}` and a `DPoP-Nonce` response header. When token
binding is `dpop`, Daythread retries the same token request once with a fresh
proof that adds the `nonce` claim from that header. The behavior is narrow and
fail-closed:

- **Bounded once.** At most one nonce retry happens per token-request call. The
  retry is immediate (no backoff) and carries a fresh `jti`. If the retried
  response is again HTTP 400 `use_dpop_nonce`, Daythread raises the existing
  redacted `ProviderError` and never sends a third request for the challenge.
- **Case-insensitive header.** `DPoP-Nonce` is read in any case (`DPoP-Nonce`,
  `dpop-nonce`, and so on). A missing, empty, or whitespace-only header value
  sends no retry and raises the same redacted `ProviderError` as before.
- **Separate attempt budget.** The nonce retry does not consume the transient
  attempt counter. After it, HTTP 5xx/429 retries continue within the existing
  `TOKEN_ATTEMPTS` budget with fresh proofs that reuse that call's nonce.
- **Token endpoint only.** Only a token request with `token_binding = "dpop"`
  handles the challenge. With device binding (`dpop=False`), the same HTTP 400
  is terminal after one request. Resource requests (`connectors._http_json`)
  and `revoke_token` do not handle `DPoP-Nonce`, and other 4xx errors
  (`invalid_dpop_proof`, `invalid_grant`, and so on) keep their existing path
  and request count.
- **No persistent state.** The nonce lives only for that call: there is no
  cross-call nonce cache, setting, schema change, migration, or audit event. A
  failed challenge never stores or replaces a token; the old token remains
  stored, and a failed refresh leaves its stored value and version unchanged.
- **Redacted errors.** The nonce header, token, and raw provider body are never
  echoed in error messages. Errors keep `redact_secret_like` and the existing
  500-character redacted detail limit.
