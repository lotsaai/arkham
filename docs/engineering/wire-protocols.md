# Wire protocol behavior

What each protocol crate's wire machine does with the credential, for maintainers. The user reference in `docs/user/reference/configuration.md` states what to configure.

## Redis

The wire machine swaps the fake password for the real one on `AUTH` and `HELLO`. When the two strings name different users, the user swaps too.

## SMTP

`DATA` passes bytes until the terminating dot, and `BDAT n` passes the next `n` octets. Neither payload is buffered. Upstream replies redact an equal-length password and leave the username as the server wrote it. A `334` challenge is not rewritten.

The wire machine rewrites `AUTH PLAIN` (inline or after `334`), `AUTH LOGIN` (two-step, or with the username inline), `AUTH XOAUTH2`, and `AUTH OAUTHBEARER`. `AUTH CRAM-MD5` and `AUTH DIGEST-MD5` are relayed unchanged.

## LDAP

The wire machine swaps the fake simple-bind password for the real one and reframes the BER message, so the two passwords need not be the same length. When the bind DN equals the fake string's DN and the real string names a different DN, the DN swaps too. A bind whose password is not the decoy is forwarded byte-identical. SASL binds are forwarded unchanged.

## NATS

The wire machine swaps a user/password or token CONNECT when every mapped field holds the decoy, and re-encodes that CONNECT as compact JSON. Those kinds ignore the INFO nonce. Unmapped `nkey`, `jwt`, and `sig` fields are copied through that re-encode. An nkey CONNECT is swapped only after the first INFO line has been read and it carried a nonce, `nkey` equals the decoy public key, `jwt` is absent, and `sig` verifies under the decoy public key over the nonce bytes. The rewritten line sets `nkey` to the real public key and `sig` to the raw URL base64 signature of the nonce under the real seed. A user-JWT CONNECT uses the same nonce and signature check against the decoy JWT. `nkey` may be absent. When `nkey` is present it must equal the decoy public key, and the rewritten line sets it to the real public key along with the real JWT and the new `sig`. That is the CONNECT `credsAuthenticator` sends. A foreign `nkey`, a bad signature, a missing nonce, or a line longer than 16 KiB is forwarded byte-identical. PUB and HPUB payloads stream untouched. Server lines such as INFO and `-ERR` redact the real password, token, public key, or user JWT back to the decoy. MSG and HMSG payloads are never rewritten. A payload that carries the real public key or the real JWT closes the connection. A payload that carries the seed is left as it is.

## AMQP

The wire machine reads the 0-9-1 `connection.start-ok` and the 1.0 `sasl-init` (or the `sasl-response` that carries the initial response). When the mechanism is `PLAIN` and the password is the decoy, it writes the real string's user and password, keeps the client's authorization identity, and re-encodes the frame, so the two passwords need not be the same length. A `PLAIN` response whose password is not the decoy is forwarded byte-identical. `AMQPLAIN`, `EXTERNAL`, `ANONYMOUS`, and `RABBIT-CR-DEMO` are forwarded unchanged. Server close and error texts (0-9-1 `connection.close` and `channel.close`, 1.0 `close`, `end`, and `detach`) that carry the real password reach the client with the decoy instead. The real password anywhere else in server bytes closes the connection. Content and transfer frames are not buffered.
