# Offline Transactions And PSAT

Atho partially signed transactions (PSAT) separate transaction preparation,
private-key signing, and network broadcast. An online coordinator discovers
UTXOs and prepares the exact transaction. An offline wallet reviews and signs
that transaction. The signed file returns to an online node for final validation
and broadcast.

PSAT improves key isolation. It does not make public-chain transactions
private: addresses, amounts, balances, and transaction graphs remain visible.

## Desktop Workflow

1. On the online client, complete the normal **Send** form.
2. Open **Offline Transaction** and select **Export Unsigned PSAT**.
3. Move the `.psat` file to the offline machine using removable media.
4. Start the signer with `atho-qt --offline`, or select **Offline** during
   onboarding.
5. Load the encrypted wallet, open **Send > Offline Transaction**, and import
   the unsigned PSAT.
6. Verify the network, transaction ID, every output address and amount, fee,
   and signature state. Unlock the wallet and select **Sign Reviewed PSAT**.
7. Return the new signed `.psat` file to the online client.
8. Import the signed file and select **Broadcast Signed PSAT**.

The online desktop can also sign an imported or newly prepared PSAT with its
unlocked wallet. Selecting **Sign Reviewed PSAT** while online opens a warning
that requires explicit confirmation. This is a convenience path, not the
recommended isolation model: use an offline device for valuable transactions.
After signing, the client verifies the output, adds the `.psat` extension when
the selected name has none, displays the exact saved path, and offers
**Show saved file**.

Signing runs as a background job. The signed transaction can be submitted
directly after canonical fee and signature validation.

Before signing, the importer rejects unsupported transaction versions,
noncanonical input locks, outputs below the consensus minimum, and oversized
unsigned transactions. Finalization also runs the canonical node transaction
validator for size, signer grouping, signatures, and the actual fee. This does
not establish that a prevout is still unspent or mature: the online node must
check those conditions against its current chain. File imports bound actual
bytes read even if a removable-media file changes during reading, and QR
imports reject oversized chunks before hex decoding.

For an oversized single-recipient payment, the existing wallet planner exports
a numbered set such as `payment-part-01-of-03.psat`. Sign and broadcast every
part in order. Each part is an independent transaction, so partial confirmation
is possible.

Unsigned PSAT preparation uses the same bounded automatic selector and
canonical size accounting as the online send path. A large wallet therefore
does not require allocating placeholder Falcon witnesses for every preview,
and the offline signer still authenticates the final prevouts, outputs, and fee
independently. See [Wallet Operation And Coin Selection](wallet.md).

## Headless Workflow

Set operator paths without putting the wallet password directly in shell
history:

```bash
export ATHO_NETWORK=testnet
export ATHO_WALLET_FILE="$HOME/atho-testnet-wallet.datafile"
export ATHO_UNSIGNED_PSAT="$HOME/unsigned-payment.psat"
export ATHO_SIGNED_PSAT="$HOME/signed-payment.psat"
read -rsp 'Wallet password: ' ATHO_WALLET_PASSWORD
printf '\n'
export ATHO_WALLET_PASSWORD
```

Prepare the unsigned file on the online coordinator:

```bash
RECIPIENT_ADDRESS='paste-a-testnet-address-here'
cargo run -p atho-wallet --bin atho-wallet -- \
  create-psat --network "$ATHO_NETWORK" --cookie-auth \
  --wallet "$ATHO_WALLET_FILE" \
  --address "$RECIPIENT_ADDRESS" --amount 1.25000000 \
  --out "$ATHO_UNSIGNED_PSAT" \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

Inspect and sign on the offline machine. `--offline` rejects every wallet
command that can contact RPC:

```bash
cargo run -p atho-wallet --bin atho-wallet -- \
  analyze-psat --offline --input "$ATHO_UNSIGNED_PSAT"

cargo run -p atho-wallet --bin atho-wallet -- \
  sign-psat --offline --wallet "$ATHO_WALLET_FILE" \
  --input "$ATHO_UNSIGNED_PSAT" --out "$ATHO_SIGNED_PSAT" \
  --wallet-password-env ATHO_WALLET_PASSWORD

cargo run -p atho-wallet --bin atho-wallet -- \
  analyze-psat --offline --input "$ATHO_SIGNED_PSAT"
```

`sign-psat` is also available without `--offline` for operators who deliberately
keep the signing wallet on a network-enabled host. It emits a warning before
signing. Offline signing remains the recommended production workflow.

Broadcast the returned signed file on the online coordinator:

```bash
cargo run -p atho-wallet --bin atho-wallet -- \
  broadcast-psat --input "$ATHO_SIGNED_PSAT" \
  --network "$ATHO_NETWORK" --cookie-auth
```

Additional commands:

```bash
# Merge non-conflicting signature groups from separate signers.
atho-wallet combine-psat --offline \
  --input signer-a.psat --input signer-b.psat --out combined.psat

# Finalize and print a broadcast-ready raw transaction without RPC.
atho-wallet finalize-psat --offline --input signed.psat
```

## File And Validation Rules

- PSAT files are versioned and bound to the Atho network, genesis, reference
  height, and active ruleset.
- The unsigned body cannot already contain a witness.
- Input metadata must exactly match transaction outpoints and use canonical
  payment locks.
- PSAT V1 includes each complete previous transaction. The signer hashes it,
  selects the named output, and independently verifies the input value and
  locking script before calculating the fee. Experimental prelaunch PSAT
  formats are rejected and must be recreated by a synchronized coordinator.
- Every output must use a canonical 33-byte Lattice or Hash payment lock.
- Signature groups cannot overlap or conflict, and every profile-specific signature is
  verified when the file is loaded.
- Files have a 16 MiB limit, reject trailing bytes, and include an integrity
  checksum.
- New PSAT and hardware-signer files use exclusive random temporary files,
  sync their contents before publication, never overwrite an existing path,
  and sync the containing directory on Unix. They are owner-read-only (`0400`)
  on Unix. Read-only permissions discourage accidental editing and metadata
  disclosure to other local users; they are not a substitute for reviewing the
  transaction details.
- Signing and signature combining are transactional in memory: signatures are
  staged, the complete candidate is revalidated, and only then replace the
  caller's signature set. A failed operation does not leave a partly modified
  PSAT object.

The offline signer cannot independently prove that an authenticated prevout is
still unspent or know current chain height. The online coordinator must remain
fully synchronized. Independently verify recipient addresses and amounts
through a separate channel for high-value payments.

## Hardware Signer Transport

The desktop **Offline Transaction** window can turn a loaded PSAT V1 into a
`.ahwr` hardware request and apply the matching `.ahws` response. The headless
reference signer also supports these files and ordered QR-frame text. The
request and response are bound to the reviewed transaction ID; see
the [Commands reference](commands.md) for the supported workflow.

## Offline Mode Boundary

`atho-qt --offline` creates no node backend, performs no RPC status polling,
and disables sync, mining, transaction preparation, and broadcast. Wallet
loading, PSAT inspection, and signing remain available. The equivalent
headless `--offline` flag blocks RPC-dependent wallet commands.

For the strongest isolation, use a machine with no network interface. Atho's
offline mode controls Atho processes; it cannot disable networking for the
operating system or unrelated applications.
