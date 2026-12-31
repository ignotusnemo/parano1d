# Parano1d ownership witness in Lean

Lean checks that a valid trace for Parano1d's address derivation exists exactly when some secret derives the target address. From a valid trace the proof recovers such a secret. Given a secret that derives the target, it constructs a valid trace.

## The ownership relation

Parano1d's signatureless authorization uses a public address derived from a secret. Address derivation mixes the secret with a fixed value called the capacity, then applies a sequence of round functions. The first part of the final state is the address.

A trace is a witness listing the initial, intermediate and final states. To be valid, it must meet three conditions.

- Reversing the initial mix recovers the fixed capacity.
- Each transition before the final state applies the prescribed round function.
- The first part of the final state matches the target address.

## The Lean theorems

- [`recoverAddress`](Ownership.lean#L25) establishes that the secret recovered from the initial state of a valid trace derives the target address.
- [`traceIffAddress`](Ownership.lean#L42) establishes the equivalence in both directions. The reverse direction applies the prescribed rounds to the mixed secret and capacity.

The statements hold for any number of rounds and any choice of round functions. The equivalence assumes that the initial mixing function has a two-sided inverse.

## Reproduce the check

From this directory, run the following command with Lean 4.37.1. Elan selects the version pinned in [lean-toolchain](lean-toolchain).

```sh
lean Ownership.lean
```

The file imports only the Lean standard library. The final commands print the axioms used by both theorems.
