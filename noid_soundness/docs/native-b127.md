# Native B127 fork validation

The isolated fork uses a single Native B127 matrix for payments and Native
Finance. Its logical State domain is `m25` and its packed physical domain
is `m24`.

## Capacity and timings

The block limit increased by 64 user pages and 32 financial action rows, to
127 pages and 160 action rows. In the local benchmark, 75 signed payments and
50 executed trades filled both limits in one block.

On an Intel Core i7-1365U, the x86-64 optimized build reduced preparation
and proving time from 23.764 seconds with the portable reference build to
17.244 seconds on the same filled block, a 27.4% reduction. Both builds
produced identical proof bytes. Verification with decoding went from
1.274 to 0.633 seconds.

The loopback migration created a token and collection before the test fork.
After the transition, the packed profile accepted payments, token purchases
and sales, redemption, and NFT mint, transfer, burn, listing, cancellation,
and purchase. A fresh node synchronized across the fork to the same tip.
Restarts preserved balances, listings and transaction receipts. Proof checks
rejected truncated terminals and substituted predecessors.

## Isolated build

With the legacy, V2, V2.1 and retirement release build inputs configured,
provide the authenticated B127 package prefix and build the isolated node.

```bash
NOID_PACKED_NATIVE_ARTIFACT_PREFIX=/path/to/packed-native-artifacts \
  cargo build --locked --release -p noid_node --bin parano1d \
  --features isolated-packed-native-fork-testnet
```

The prefix identifies three inputs with the extensions `.parts`, `.recipe`,
and `.field-r1cs.zst`. The total package size is 54,659,875 bytes. The node
checks the following bank at startup and reconstructs its working layout from
the embedded package.

```text
0af921e8a9f92d23ce1102d5e1f4a9b39354f16a41e969856a3767ef21218b28
```

The prover builds map coefficients in bounded batches over the fixed matrix.
It uses no resident column index.

## Soundness conditions

The bank pins the State relation, source layout and ordered BLAKE3 path
compression relation. A shared commitment binds their packed fields and bit
views. The transcript fixes the corresponding claims before the challenges
that combine them. Each successor binds the exact predecessor and its
carried fixed-map evaluation. The terminal checks the residual map evaluation
against the pinned matrix. The activation transition binds the authenticated
legacy state.

The shared BaseFold profile uses rate `1/4`, codeword position log 21, and
133 queries. The local algebraic bounds assume independent ideal C1
challenges with conditional support `2^255`. Their recursive composition
also depends on binding the full set of shared openings, representing each
required ancestor and child, and accounting for the actual BLAKE3 Merkle and
Poseidon2b duplex interfaces in QROM. The 16-bit pre-query grind contributes
no credit to the post-quantum comparison. The production W65/H133 certificate
specifies the security game and resource premises for that comparison.
[Production History certificate](category-one.md)
