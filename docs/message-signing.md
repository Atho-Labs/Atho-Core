# Message Signing

Atho desktop client Settings includes local message signing and verification.

The same workflow is available headlessly through `atho-wallet sign-message`
and `atho-wallet verify-message`, with bitcoin-style aliases
`signmessage` and `verifymessage`.

Message signatures prove control of an Atho address. They do not authorize a
payment and they are never valid as transaction signatures.

## Sign

Open the desktop client, load a wallet, then go to **Settings** and use
**Message Signatures**.

Headless equivalent:

Set the wallet path and address, then read the password without writing it to
shell history:

```bash
export ATHO_WALLET_FILE="$HOME/atho-wallet.datafile"
export SIGNING_ADDRESS='paste-a-wallet-owned-address-here'
read -rsp 'Wallet password: ' ATHO_WALLET_PASSWORD
printf '\n'
export ATHO_WALLET_PASSWORD
cargo run -p atho-wallet --bin atho-wallet -- \
  signmessage --wallet "$ATHO_WALLET_FILE" \
  --address "$SIGNING_ADDRESS" --message "Atho operator proof" \
  --out "$HOME/atho-proof.txt" \
  --wallet-password-env ATHO_WALLET_PASSWORD
unset ATHO_WALLET_PASSWORD
```

The signer creates a copyable proof block:

```text
-----BEGIN ATHO SIGNED MESSAGE-----
Version: 1
Network: atho-mainnet
Address: A...
PublicKeyHex: ...
MessageHex: ...
SignatureHex: ...
-----END ATHO SIGNED MESSAGE-----
```

The proof includes the address, network, profile-specific public key, message
bytes, and signature. Both Lattice (Falcon-512) and Hash (FIPS 205
SLH-DSA-SHAKE-128s) use this same workflow and armor. Verification selects the
algorithm from the validated address; no user-supplied algorithm override is
accepted. Either owned branch can sign even while the other is selected for
payments. The same mnemonic and seed passphrase recover both branches; see
[Signature Profiles](signature-profiles.md).

## Verify

Paste the full proof block into the Verify panel. The client checks:

- the address checksum and network,
- the public key derives to the address payment digest,
- the signature uses the `ATHO_MESSAGE_SIGN_V1` domain,
- the exact message bytes match the signature.

Changing the message, address, public key, signature, or network makes
verification fail.

Headless equivalent:

```bash
cargo run -p atho-wallet --bin atho-wallet -- verifymessage --proof-file "$HOME/atho-proof.txt"
```

## Security Boundary

Signing stays local to the wallet. Atho does not expose private-key message
signing through the public HTTP API.

The parser bounds armored input before allocating decoded fields, rejects
unknown/duplicate fields and inconsistent key/signature lengths, and limits
messages to 65,536 bytes. Network, address ownership, domain and exact bytes are
checked before success. Message proofs cannot be substituted for transaction
witnesses. Both algorithms are stateless, not nonce-free; normal signing uses
operating-system randomness and fails closed when it is unavailable.
