# Nova light mode

This fork adds a light-wallet mode to Sparrow. Header verification on an Electrum server stands on a **Nova folding proof of the header chain** instead of the checkpoints compiled into the binary. The mode also cross-references the proof with those checkpoints, with the Electrum server Sparrow polls, and optionally with a **Utreexo** node.

The proofs come from `nova-header-chain` in [patrickdugan/zk-rusto-no-bitcoino](https://github.com/patrickdugan/zk-rusto-no-bitcoino), branch `feat/testnet4-recursive-chain`:

- The system is Nova 0.76 over Pallas/Vesta with IPA commitments. There is no trusted setup.
- The compressed proof is Spartan, about 13 KB for any chain length.
- The bundled testnet4 proof covers heights 0 to 158,970. It starts from the consensus genesis state, so no checkpoint is trusted below 158,970.

## What upstream Sparrow does

Upstream master (2.5.7-dev) already verifies transactions on Electrum servers:

- It fetches `blockchain.transaction.get_merkle` proofs.
- It checks them against headers it validates itself.
- Those headers are anchored at checkpoints compiled into drongo (`checkpoints/<network>.txt`). Each pin is the hash of the last header of a difficulty period.

Above the last pin, `HeaderChainState` enforces the following on mainnet and signet:

- linkage;
- the required difficulty with retargets;
- proof of work;
- median time past.

That anchor and its rules have known gaps:

- **The pins are trusted because they ship in the binary.** Nothing checks them against the chain's work.
- **Testnet4 is validated with relaxed rules.** Each header's own target is taken as the required one, so the 20-minute min-difficulty rule and BIP94 are not modelled. Chain work is counted as the number of headers.
- **The first ten headers above the anchor skip the median-time-past check**, because the eleven timestamps below the anchor are unknown.

## What Nova light mode changes

When the mode is on and the server is an Electrum server (public or private) on mainnet or testnet4, Sparrow does the following at connect time.

1. **It verifies the proof.** The Rust verifier `btc-header-fold verify-bundle` runs as a subprocess, since there is no Java Nova verifier. Its output is not trusted on its own:
   - The verifier key must hash to the key pinned for the bundle's circuit and fold width. The key is exported once and cached (about 137 MB for testnet4 at k=5).
   - The receipt must name the bundle's own statement, network, proof hash, starting-state hash and header count.
   - Receipts are cached against the hashes of the bundle, the key and the verifier binary. Loading the key dominates the cost.
2. **It checks where the proof starts.**
   - A proof starting at height 0 must start from the genesis state that `NovaChainState.genesis` computes in Java (`9c82dffe…` on testnet4).
   - A proof starting from a later checkpoint is accepted only if that checkpoint hash-links to the compiled checkpoints.
3. **It binds the proven end state to the server's headers.** The receipt gives the proven tip (height, hash, chain work) and the SHA-256 of the full 17-element end state:
   - height and tip hash;
   - chain work;
   - the period's nBits and start time;
   - the last 11 timestamps.

   Sparrow fetches the headers that state is made of and checks that they hash-link to the proven tip. It rebuilds the state from them, and the result must hash to `end_state_sha256`. A server not on the proven chain cannot pass this step.
4. **It audits the compiled checkpoints.**
   - If the proven tip is above the last pin, the headers from the pin to the tip must descend from the pin's hash.
   - If the tip is below the last pin, the headers up to the pin are validated natively from the proven state under the full rules, and must end at the pin's hash.
   - Every pin inside the fetched range must match.
5. **It anchors there.** The anchor is the higher of the proven tip and the last pin. Pins below the anchor stay as linkage anchors for historical headers, as upstream uses them. Period ends between the last pin and the proven tip are added as further anchored heights, so every linkage range stays within one 2,016-header chunk.
6. **It validates everything above the anchor with `NovaChainState`.** This is a port of the circuit's native rules, so live validation is the same statement the proof makes:
   - linkage and BIP34/66/65 version minimums;
   - median time past from the first header;
   - compact-target validity, nBits continuity and the exact retarget;
   - on testnet4, the 20-minute min-difficulty rule and the BIP94 timewarp rule;
   - proof of work;
   - exact chain work, `floor(2^256/(target+1))`.

   On top of that, the two-hour future bound is checked against the local clock. The circuit leaves that bound out because a proof has no clock.

Transaction verification is then mandatory on any server and network the mode covers. Merkle proofs are verified exactly as upstream does it, against headers that now descend from the proof.

### Cross-references

| Source | What is checked |
|---|---|
| Nova proof | Validity and exact work of the header chain from genesis (testnet4) or from a linked checkpoint (mainnet) |
| Compiled checkpoints | The last pin, and every pin in the fetched range, must lie on the proven chain |
| Electrum server (the polling upstream already does) | Its headers must rebuild the proven end state; its later headers must pass the full rules; its merkle proofs must reconstruct verified headers |
| Utreexo node (optional) | Its block hash at the proven tip, and at the highest height it and the verified store share, must match; its accumulator roots must be well formed. Its inclusion proofs for wallet outputs are checked here against its roots, using leaf hashes computed from the wallet's own data |

The Utreexo node speaks Bitcoin Core's chain RPCs, which Floresta and utreexod both do:

- `getblockcount`, `getbestblockhash`, `getblockhash`;
- roots: utreexod's `getutreexoroots <blockhash>` (with the leaf count), or Floresta's `getroots`;
- inclusion proofs: utreexod's `proveutxochaintipinclusion`. Floresta has no inclusion-proof RPC.

Leaf hashes follow BIP-182:

- `SHA-512/256(SHA-512("UtreexoV1") ‖ SHA-512("UtreexoV1") ‖ LeafData)`.
- The block hash in `LeafData` is the Nova-verified hash of the block that created the output.

Utreexo roots are not committed in any header. A Utreexo node is therefore a witness: disagreement is reported in the status bar and log, and agreement raises the cost of deceiving the wallet.

## Limits

- **The proof covers headers, not transactions or the UTXO set.** It says the proven chain is valid and carries the stated work. It does not say that no heavier chain exists. A reorganisation deeper than the anchor cannot be followed and needs a newer proof.
- **The verifier is external.** It is a Rust binary that must be built and configured. The Java side pins its key and binds its receipt, so a modified binary can at most claim that a bundle verified. That claim is cached by the hash of the binary.
- **Mainnet proofs are checkpoint-anchored.** The available mainnet proofs start at height 958,986, so on mainnet the mode adds full-state validation and the checkpoint audit but still trusts the linked checkpoint. Only testnet4 has a genesis-anchored proof.
- **The circuit has no header-hash accumulator.** Historical headers are therefore verified by hash linkage to the nearest anchored height, as upstream does.
- **The Utreexo cross-check is tested against rustreexo's vectors and simulated nodes.**
  - The proof verifier passes all 13 rustreexo vectors.
  - The RPC plumbing is tested against simulated Floresta and utreexod nodes.
  - utreexod has no testnet4 support, so testnet4 inclusion proofs need another source.

## Using it

1. Build the verifier from `zk-rusto-no-bitcoino`, branch `feat/testnet4-recursive-chain`:

   ```
   cd integrations/nova-header-chain
   cargo build --release --locked --bin btc-header-fold
   ```

   On Windows, use the MSVC toolchain. On CPUs without ADX, run `scripts/vendor-nova-noasm.sh` first.
2. In **Settings → Server → Nova Light Mode**:
   - Turn on **Verify Chain by Proof**.
   - Point **Verifier** at the binary.
   - Leave **Proof Files** empty to use the bundled testnet4 proof, or choose `.nht4`/`.nhc1` bundles. Several bundles are chained in order, each starting from the state the previous one ended in.
   - Optionally set **Utreexo Node** to a JSON-RPC URL such as `http://user:pass@127.0.0.1:8332`.

   The binary can also be set with the `-Dsparrow.nova.verifier` property or the `SPARROW_NOVA_VERIFIER` environment variable.
3. Connect. The status bar and log report the anchor, for example `Nova proof from genesis to height 158970 (...), anchored at height 158970, 1 compiled checkpoint audited`.

## Tests

`./gradlew test` runs the offline tests. Fixtures are from `nova-header-chain` at de607d3.

- `NovaChainStateTest`:
  - The Java genesis state hashes to the Rust anchor.
  - The rules match Bitcoin Core 31.1 on hash, chain work, time and median time at every testnet4 height from 0 to 4,100.
  - The proof receipts' start and end states are rebuilt from headers: genesis→2,020; the min-difficulty range 100,700→100,900; mainnet 1,000→1,100.
  - The first mainnet retarget is checked.
  - Mutated headers fail the rule the Rust circuit names.
- `NovaAnchorTest`:
  - Both anchor paths are covered: tip below the last pin, and tip above it.
  - The checkpoint audit is checked.
  - A server off the proven chain, a contradicting pin, a wrong end state, a false genesis claim and unrelated chained proofs are each rejected.
  - Receipt-to-bundle binding is checked.
- `NovaHeaderSyncTest`:
  - `ElectrumServer`'s store, historical linkage and reorg handling run on a Nova anchor.
  - A forged min-difficulty header without the 20-minute gap is refused under the full rules.
- `UtreexoProofTest` runs the rustreexo proof vectors and the BIP-182 leaf hash.
- `UtreexoCrossCheckTest` runs the cross-check against simulated Floresta and utreexod nodes.

`./gradlew verifyNova -PnovaVerifier=PATH [-PnovaServer=host:port]` runs `NovaLiveTest` against the real verifier and a live testnet4 Electrum server (default `mempool.space:40002`):

- The fixture bundle verifies, and a tampered proof and an altered start state are rejected.
- The bundled 0–158,970 proof anchors the live server, with the last compiled testnet4 checkpoint audited.
- Every header from the anchor to the server's tip passes the full rules.
- The tip block's coinbase is proven against the verified header.

## Results

These were measured on 2026-11-11 on Windows 11 (Ryzen AI 9 365, Temurin 25.0.5+8). The verifier was built from `feat/testnet4-recursive-chain` at de607d3, using the MSVC toolchain.

| Step | Result |
|---|---|
| Testnet4 k=5 verifier key export | 137,520,328 bytes, SHA-256 `1ae88a7b…8c24` (equal to the pin), about 60 s |
| Bundled proof 0→158,970 | Verified in 99 s wall, almost all of it loading the key. The verifier reports 2–12 s for the verification itself |
| Anchor against `mempool.space:40002` | 2.6 s. 9,787 headers fetched (149,184–158,970). The end state rebuilt from them matched `6cef2039…`. The last compiled testnet4 checkpoint (149,183) was audited |
| Headers above the anchor | 1,607 headers (158,971–160,577), 1,296 of them min-difficulty, validated under the full testnet4 rules in 293 ms |
| Inclusion | The coinbase of block 160,577 was proven against the Nova-anchored header |
| Tampering | A flipped proof byte and an altered starting state were both rejected by the verifier (`Invalid output hash in R1CS instances`) |
| In the app (`./gradlew run --args="-n testnet4 -l INFO"`, public server `mempool.space:40002`) | Bundled proof verified in 85 s; anchor established 3 s later; the Nova header store (`headers/nova/158971`) synced 1,617 headers to 160,587 under the full rules. Its tip hash `000000009db7…d508` equals mempool.space's REST API tip |
| Reconnect to a second server (`blackie.c3-soft.com:57010`) | The anchor was re-established against that server's headers, with the proof taken from the session cache |
