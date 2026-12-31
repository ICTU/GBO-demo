# oid4vc-kit — OpenID4VC building blocks (Go library)

Protocol building blocks for services that issue or verify credentials for EUDI
wallets. The protocol packages hold no state and, apart from `statuslist.Fetch`,
do no I/O; callers keep replay state, nonces and keys. The separate `lote`
adapter fetches and caches signed GBO PID trust lists. Used by
`eudi-credential-issuer`, `eudi-wallet-verifier`, `test-relying-party` and host
provisioning.

| Package                 |                                                                                                                                                                                                                                                                                        |
| ----------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `lote`                  | HTTPS adapter for the GBO role-specific LoTE lists; independently pinned signer, hourly in-use refresh and cache bounded by signed expiry                                                                                                                                              |
| `x5c`                   | verify an `x5c` chain (or a COSE `x5chain`) against named trust anchor sets, with an optional required EKU                                                                                                                                                                             |
| `dpop`                  | verify DPoP proofs (RFC 9449), including `ath`                                                                                                                                                                                                                                         |
| `clientattest`          | verify a client attestation and its PoP (draft-ietf-oauth-attestation-based-client-auth)                                                                                                                                                                                               |
| `keyattest`             | verify key attestations in JWT format (OpenID4VCI 1.0 Appendix D.1)                                                                                                                                                                                                                    |
| `oid4vci`               | OpenID4VCI 1.0 messages, `jwt` key proof verification (Appendix F.1) and encrypted credential requests and responses (section 10; ECDH-ES, A128GCM/A256GCM)                                                                                                                            |
| `sdjwtvc`               | issue and parse SD-JWT VC (`dc+sd-jwt`)                                                                                                                                                                                                                                                |
| `mdoc`                  | issue and verify ISO mdoc (`mso_mdoc`): IssuerSigned with the MSO as COSE_Sign1, a status list reference in the MSO; verify a DeviceResponse with its device signature over the OpenID4VP session transcript (OpenID4VP 1.0 appendix B.2)                                              |
| `oid4vp`                | the verifier side of OpenID4VP 1.0 as HAIP 1.0 profiles it: the signed request object and the encrypted response (`direct_post.jwt`) with one SD-JWT VC or one mdoc, and its status                                                                                                    |
| `statuslist`            | encode, decode, sign and verify Token Status Lists (one bit per entry), as JWT or as CWT, and verify the identifier list of an mdoc; a signer carries EKU `1.3.6.1.5.5.7.3.45` (`id-kp-oauthStatusSigning`, registered by IANA) or `1.3.6.1.5.5.7.3.127` (the NL Wallet's placeholder) |
| `testpki`, `testwallet` | for tests only: throwaway certificate chains and the messages a wallet and its provider send                                                                                                                                                                                           |

Only ES256 is supported, and for an mdoc device signature also ESP256, its fully
specified name. Dependencies are the standard library, `go-jose`, and for `mdoc`
`fxamacker/cbor` and `veraison/go-cose`.
