import Std

/-! The ownership witness relation for Parano1d's signatureless authorization.
Each state has two parts. Type `L` represents one part of that state. -/

namespace Parano1d.Ownership

variable {L : Type}

def runRounds (step : Nat → L × L → L × L) (initial : L × L) :
    Nat → L × L
  | 0 => initial
  | i + 1 => step i (runRounds step initial i)

def address (mix : L × L → L × L) (step : Nat → L × L → L × L)
    (n : Nat) (capacity secret : L) : L :=
  (runRounds step (mix (secret, capacity)) n).1

def traceValid (unmix : L × L → L × L) (step : Nat → L × L → L × L)
    (n : Nat) (capacity target : L) (trace : Nat → L × L) : Prop :=
  (unmix (trace 0)).2 = capacity ∧
  (∀ i, i < n → trace (i + 1) = step i (trace i)) ∧ (trace n).1 = target

/-- The first coordinate of the unmixed initial state is a secret for the target address. -/
theorem recoverAddress (mix unmix : L × L → L × L)
    (mix_unmix : ∀ x, mix (unmix x) = x)
    (step : Nat → L × L → L × L) (n : Nat) (capacity target : L)
    (trace : Nat → L × L) (h : traceValid unmix step n capacity target trace) :
    address mix step n capacity (unmix (trace 0)).1 = target := by
  obtain ⟨hcap, hstep, hout⟩ := h
  have initial : mix ((unmix (trace 0)).1, capacity) = trace 0 := by
    rw [← hcap]
    exact mix_unmix (trace 0)
  have agrees (i : Nat) (hi : i ≤ n) :
      runRounds step (mix ((unmix (trace 0)).1, capacity)) i = trace i := by
    induction i with
    | zero => exact initial
    | succ i ih => rw [runRounds, ih (by omega), ← hstep i (by omega)]
  exact (congrArg Prod.fst (agrees n (Nat.le_refl n))).trans hout

/-- Valid traces exist exactly for addresses obtained from some secret. -/
theorem traceIffAddress (mix unmix : L × L → L × L)
    (mix_unmix : ∀ x, mix (unmix x) = x) (unmix_mix : ∀ x, unmix (mix x) = x)
    (step : Nat → L × L → L × L) (n : Nat) (capacity target : L) :
    (∃ trace, traceValid unmix step n capacity target trace) ↔
      ∃ s, address mix step n capacity s = target := by
  constructor
  · rintro ⟨tr, valid⟩
    exact ⟨(unmix (tr 0)).1, recoverAddress mix unmix mix_unmix step n capacity target tr valid⟩
  · rintro ⟨s, hs⟩
    refine ⟨runRounds step (mix (s, capacity)), ?_, ?_, hs⟩
    · change (unmix (mix (s, capacity))).2 = capacity
      rw [unmix_mix]
    · intros
      rfl

end Parano1d.Ownership

#print axioms Parano1d.Ownership.recoverAddress
#print axioms Parano1d.Ownership.traceIffAddress
