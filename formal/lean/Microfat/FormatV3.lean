import Microfat.FormatV2
import Microfat.ElfFilter

/-!
Formal specification and kernel-checked proofs for Microfat Format v3 (`SPEC-0010`):
- Canonical binary index serialization, trailing-byte rejection, and exact length bounds
- Explicit 1-byte per-block codec enum (`0 = none`, `1 = zstd`, `2 = lz4`)
- Monotonic non-overlapping dictionary & block pool bounds
- Contiguous exact variant extent partitioning `[0, uncompressedSize)`
- Format v3 `trim` block-pool compaction & extent reindexing soundness
- Chunk-local x86-64 BCJ+RIP and ARM64 BL/B/ADRP filter reassembly parity
-/

open Microfat.FormatV2

namespace Microfat.FormatV3

abbrev indexMagicV3 : List UInt8 := [0x00, 0xFA, 0x4D, 0x33]
abbrev formatVersion3 : UInt16 := 3
abbrev v3MaxBlockRawSize : Nat := 4 * 1024 * 1024
abbrev v3MaxBlocks : Nat := 65536
abbrev v3MaxVariants : Nat := 32
abbrev v3MaxExtentsPerVariant : Nat := 65536
abbrev v3MaxPayloadSize : Nat := 1024 * 1024 * 1024
abbrev machineNone : UInt16 := 0
abbrev machineX86_64 : UInt16 := 62
abbrev machineAArch64 : UInt16 := 183

private theorem u32_ofNat_toNat {n : Nat} (h : n < UInt32.size) :
    (UInt32.ofNat n).toNat = n := by
  rw [UInt32.toNat_ofNat']
  exact Nat.mod_eq_of_lt h

private theorem u32_ofNat_ne_zero {n : Nat} (hpos : 0 < n) (hlt : n < UInt32.size) :
    (UInt32.ofNat n == 0) = false := by
  apply Bool.eq_false_iff.mpr
  intro hz
  have h0 : (UInt32.ofNat n).toNat = (0 : UInt32).toNat :=
    congrArg UInt32.toNat (beq_iff_eq.mp hz)
  rw [u32_ofNat_toNat hlt] at h0
  have hz0 : (0 : UInt32).toNat = 0 := rfl
  rw [hz0] at h0
  omega

private theorem list_pos_of_not_isEmpty {α : Type} {xs : List α} (h : (!xs.isEmpty) = true) :
    0 < xs.length := by
  cases xs with
  | nil => simp at h
  | cons _ _ => simp

/-! ### Fixed 32-Byte Raw Digest Codec -/

def encodeFixed32 (bs : List UInt8) : Option (List UInt8) :=
  if bs.length == 32 then some bs else none

def decodeFixed32 (input : List UInt8) : Option (List UInt8 × List UInt8) :=
  if input.length < 32 then none else some (input.take 32, input.drop 32)

theorem decodeFixed32_encodeFixed32 (bs rest payload : List UInt8)
    (henc : encodeFixed32 bs = some payload) :
    decodeFixed32 (payload ++ rest) = some (bs, rest) := by
  simp only [encodeFixed32] at henc
  split at henc
  · rename_i hlen
    have h32 : bs.length = 32 := by simpa using hlen
    simp only [Option.some.injEq] at henc
    subst henc
    simp only [decodeFixed32]
    have hnot : ¬((bs ++ rest).length < 32) := by
      simp [h32]
    simp only [hnot, ↓reduceIte]
    have ht : (bs ++ rest).take 32 = bs := by
      rw [← h32]
      exact List.take_left' rfl
    have hd : (bs ++ rest).drop 32 = rest := by
      rw [← h32]
      exact List.drop_left' rfl
    simp [ht, hd]
  · contradiction

theorem decodeFixed32_len {input payload rest : List UInt8} :
    decodeFixed32 input = some (payload, rest) →
    input.length = 32 + rest.length ∧ payload.length = 32 := by
  intro h
  simp only [decodeFixed32] at h
  split at h
  · contradiction
  · rename_i hge
    have hle : 32 ≤ input.length := Nat.le_of_not_lt hge
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    rcases h with ⟨rfl, rfl⟩
    simp [List.length_take, List.length_drop, Nat.min_eq_left hle]
    omega

/-! ### Per-Block 1-Byte Codec Enum (`SPEC-0010` / `REQ-0010-03`) -/

inductive V3BlockCodec where
  | none
  | zstd
  | lz4
  deriving DecidableEq, Repr

def V3BlockCodec.toByte : V3BlockCodec → UInt8
  | .none => 0
  | .zstd => 1
  | .lz4  => 2

def V3BlockCodec.ofByte : UInt8 → Option V3BlockCodec
  | 0 => some .none
  | 1 => some .zstd
  | 2 => some .lz4
  | _ => none

theorem V3BlockCodec.ofByte_toByte (c : V3BlockCodec) :
    V3BlockCodec.ofByte c.toByte = some c := by
  cases c <;> rfl

def decodeU8 (input : List UInt8) : Option (UInt8 × List UInt8) :=
  match input with
  | b :: rest => some (b, rest)
  | [] => none

theorem decodeU8_len {input rest : List UInt8} {b : UInt8} :
    decodeU8 input = some (b, rest) → input.length = 1 + rest.length := by
  intro h
  cases input with
  | nil => simp [decodeU8] at h
  | cons x xs =>
      simp only [decodeU8, Option.some.injEq, Prod.mk.injEq] at h
      rcases h with ⟨_, rfl⟩
      simp; omega

/-! ### Format v3 Data Model -/

structure V3BlockMeta where
  offset         : UInt64
  compressedSize : UInt32
  rawSize        : UInt32
  codec          : V3BlockCodec
  sha256         : List UInt8
  deriving DecidableEq, Repr

structure V3ExecRange where
  startPos : UInt64
  endPos   : UInt64
  deriving DecidableEq, Repr

structure V3Extent where
  blockIdx      : UInt32
  variantOffset : UInt64
  length        : UInt32
  filtered      : Bool
  filterBasePos : UInt32
  deriving DecidableEq, Repr

structure V3VariantMeta where
  level            : List UInt8
  filtered         : Bool
  uncompressedSize : UInt64
  origSHA256       : List UInt8
  execRanges       : List V3ExecRange
  extents          : List V3Extent
  deriving DecidableEq, Repr

structure V3Index where
  version     : UInt16
  appName     : List UInt8
  targetOS    : List UInt8
  targetArch  : List UInt8
  createdUnix : UInt64
  machine     : UInt16
  hasDict     : Bool
  dictOffset  : UInt64
  dictSize    : UInt32
  dictID      : UInt32
  dictSHA256  : List UInt8
  blocks      : List V3BlockMeta
  variants    : List V3VariantMeta
  deriving DecidableEq, Repr

def V3BlockMeta.Canonical (b : V3BlockMeta) : Prop :=
  b.sha256.length = 32

def V3Extent.Canonical (machine : UInt16) (e : V3Extent) : Prop :=
  (e.filtered = false → e.filterBasePos = 0) ∧
  (e.filtered = true → machine = machineX86_64 ∨ machine = machineAArch64)

def V3VariantMeta.Canonical (machine : UInt16) (v : V3VariantMeta) : Prop :=
  0 < v.level.length ∧ v.level.length < 256 ∧
  v.origSHA256.length = 32 ∧
  v.execRanges.length < UInt32.size ∧
  !v.extents.isEmpty ∧ v.extents.length < UInt32.size ∧
  ∀ e ∈ v.extents, V3Extent.Canonical machine e

def V3Index.Canonical (idx : V3Index) : Prop :=
  idx.version = formatVersion3 ∧
  idx.appName.length < 65536 ∧
  0 < idx.targetOS.length ∧ idx.targetOS.length < 256 ∧
  0 < idx.targetArch.length ∧ idx.targetArch.length < 256 ∧
  (idx.machine = machineNone ∨ idx.machine = machineX86_64 ∨ idx.machine = machineAArch64) ∧
  (if idx.hasDict then idx.dictSHA256.length = 32
   else idx.dictOffset = 0 ∧ idx.dictSize = 0 ∧ idx.dictID = 0 ∧ idx.dictSHA256 = []) ∧
  !idx.blocks.isEmpty ∧ idx.blocks.length < UInt32.size ∧
  !idx.variants.isEmpty ∧ idx.variants.length < UInt32.size ∧
  (∀ b ∈ idx.blocks, b.Canonical) ∧
  (∀ v ∈ idx.variants, v.Canonical idx.machine)

/-! ### Format v3 Canonical Codecs -/

def encodeV3Block (b : V3BlockMeta) : Option (List UInt8) :=
  Option.bind (encodeFixed32 b.sha256) fun shaBytes =>
  some (encodeU64 b.offset ++ encodeU32 b.compressedSize ++ encodeU32 b.rawSize ++ [b.codec.toByte] ++ shaBytes)

def decodeV3Block (input : List UInt8) : Option (V3BlockMeta × List UInt8) :=
  Option.bind (decodeU64 input) fun (off, r1) =>
  Option.bind (decodeU32 r1) fun (csz, r2) =>
  Option.bind (decodeU32 r2) fun (rsz, r3) =>
  Option.bind (decodeU8 r3) fun (cb, r4) =>
  Option.bind (V3BlockCodec.ofByte cb) fun codec =>
  Option.bind (decodeFixed32 r4) fun (sha, r5) =>
  some ({ offset := off, compressedSize := csz, rawSize := rsz, codec := codec, sha256 := sha }, r5)

theorem decodeV3Block_encodeV3Block (b : V3BlockMeta) (bs rest : List UInt8)
    (henc : encodeV3Block b = some bs) :
    decodeV3Block (bs ++ rest) = some (b, rest) := by
  simp only [encodeV3Block, Option.bind_eq_some_iff, Option.some.injEq] at henc
  rcases henc with ⟨shaBytes, hsha, rfl⟩
  simp only [decodeV3Block, List.append_assoc]
  rw [decodeU64_encodeU64]; simp only [Option.bind_some]
  rw [decodeU32_encodeU32]; simp only [Option.bind_some]
  rw [decodeU32_encodeU32]; simp only [Option.bind_some]
  simp only [List.cons_append, List.nil_append, decodeU8, Option.bind_some]
  rw [V3BlockCodec.ofByte_toByte]; simp only [Option.bind_some]
  rw [decodeFixed32_encodeFixed32 b.sha256 rest shaBytes hsha]
  rfl

theorem decodeV3Block_len {input rest : List UInt8} {b : V3BlockMeta} :
    decodeV3Block input = some (b, rest) → input.length = 49 + rest.length := by
  intro h
  simp only [decodeV3Block, Option.bind_eq_some_iff, Prod.exists] at h
  rcases h with ⟨off, r1, h1, csz, r2, h2, rsz, r3, h3, cb, r4, h4, c, _, sha, r5, h5, hres⟩
  have l1 := decodeU64_len h1
  have l2 := decodeU32_len h2
  have l3 := decodeU32_len h3
  have l4 := decodeU8_len h4
  have l5 := (decodeFixed32_len h5).1
  simp only [Option.some.injEq, Prod.mk.injEq] at hres
  rcases hres with ⟨_, rfl⟩
  omega

def encodeV3Blocks : List V3BlockMeta → Option (List UInt8)
  | [] => some []
  | b :: bs =>
      match encodeV3Block b, encodeV3Blocks bs with
      | some eb, some ebs => some (eb ++ ebs)
      | _, _ => none

def decodeV3Blocks : Nat → List UInt8 → Option (List V3BlockMeta × List UInt8)
  | 0, rest => some ([], rest)
  | n + 1, input =>
      Option.bind (decodeV3Block input) fun (b, r1) =>
      Option.bind (decodeV3Blocks n r1) fun (bs, r2) =>
      some (b :: bs, r2)

theorem decodeV3Blocks_encodeV3Blocks (bs : List V3BlockMeta) (payload rest : List UInt8)
    (henc : encodeV3Blocks bs = some payload) :
    decodeV3Blocks bs.length (payload ++ rest) = some (bs, rest) := by
  induction bs generalizing payload with
  | nil =>
      simp [encodeV3Blocks] at henc
      subst henc
      simp [decodeV3Blocks]
  | cons b tl ih =>
      simp only [encodeV3Blocks] at henc
      cases hb : encodeV3Block b with
      | none => simp [hb] at henc
      | some eb =>
          cases htl : encodeV3Blocks tl with
          | none => simp [hb, htl] at henc
          | some etl =>
              simp only [hb, htl, Option.some.injEq] at henc
              subst henc
              simp only [List.length_cons, decodeV3Blocks, List.append_assoc]
              rw [decodeV3Block_encodeV3Block b eb (etl ++ rest) hb]
              simp only [Option.bind_some]
              rw [ih etl htl]
              rfl

theorem decodeV3Blocks_len : ∀ (n : Nat) (input rest : List UInt8) (bs : List V3BlockMeta),
    decodeV3Blocks n input = some (bs, rest) →
    bs.length = n ∧ input.length = 49 * n + rest.length
  | 0, input, rest, bs, h => by
      simp only [decodeV3Blocks, Option.some.injEq, Prod.mk.injEq] at h
      rcases h with ⟨rfl, rfl⟩
      simp
  | n + 1, input, rest, bs, h => by
      simp only [decodeV3Blocks, Option.bind_eq_some_iff, Prod.exists] at h
      rcases h with ⟨b, r1, h1, tl, r2, h2, hres⟩
      have hl1 := decodeV3Block_len h1
      have hl2 := decodeV3Blocks_len n r1 r2 tl h2
      simp only [Option.some.injEq, Prod.mk.injEq] at hres
      rcases hres with ⟨rfl, rfl⟩
      exact ⟨by simp [hl2.1], by omega⟩

def encodeV3ExecRange (r : V3ExecRange) : List UInt8 :=
  encodeU64 r.startPos ++ encodeU64 r.endPos

def decodeV3ExecRange (input : List UInt8) : Option (V3ExecRange × List UInt8) :=
  Option.bind (decodeU64 input) fun (s, r1) =>
  Option.bind (decodeU64 r1) fun (e, r2) =>
  some ({ startPos := s, endPos := e }, r2)

theorem decodeV3ExecRange_encodeV3ExecRange (r : V3ExecRange) (rest : List UInt8) :
    decodeV3ExecRange (encodeV3ExecRange r ++ rest) = some (r, rest) := by
  simp only [encodeV3ExecRange, decodeV3ExecRange, List.append_assoc]
  rw [decodeU64_encodeU64]; simp only [Option.bind_some]
  rw [decodeU64_encodeU64]; rfl

theorem decodeV3ExecRange_len {input rest : List UInt8} {r : V3ExecRange} :
    decodeV3ExecRange input = some (r, rest) → input.length = 16 + rest.length := by
  intro h
  simp only [decodeV3ExecRange, Option.bind_eq_some_iff, Prod.exists] at h
  rcases h with ⟨s, r1, h1, e, r2, h2, hres⟩
  have l1 := decodeU64_len h1
  have l2 := decodeU64_len h2
  simp only [Option.some.injEq, Prod.mk.injEq] at hres
  rcases hres with ⟨_, rfl⟩
  omega

def encodeV3ExecRanges : List V3ExecRange → List UInt8
  | [] => []
  | r :: rs => encodeV3ExecRange r ++ encodeV3ExecRanges rs

def decodeV3ExecRanges : Nat → List UInt8 → Option (List V3ExecRange × List UInt8)
  | 0, rest => some ([], rest)
  | n + 1, input =>
      Option.bind (decodeV3ExecRange input) fun (r, r1) =>
      Option.bind (decodeV3ExecRanges n r1) fun (rs, r2) =>
      some (r :: rs, r2)

theorem decodeV3ExecRanges_encodeV3ExecRanges (rs : List V3ExecRange) (rest : List UInt8) :
    decodeV3ExecRanges rs.length (encodeV3ExecRanges rs ++ rest) = some (rs, rest) := by
  induction rs with
  | nil => simp [encodeV3ExecRanges, decodeV3ExecRanges]
  | cons r tl ih =>
      simp only [encodeV3ExecRanges, List.length_cons, decodeV3ExecRanges, List.append_assoc]
      rw [decodeV3ExecRange_encodeV3ExecRange]; simp only [Option.bind_some]
      rw [ih]; rfl

theorem decodeV3ExecRanges_len : ∀ (n : Nat) (input rest : List UInt8) (rs : List V3ExecRange),
    decodeV3ExecRanges n input = some (rs, rest) →
    rs.length = n ∧ input.length = 16 * n + rest.length
  | 0, input, rest, rs, h => by
      simp only [decodeV3ExecRanges, Option.some.injEq, Prod.mk.injEq] at h
      rcases h with ⟨rfl, rfl⟩
      simp
  | n + 1, input, rest, rs, h => by
      simp only [decodeV3ExecRanges, Option.bind_eq_some_iff, Prod.exists] at h
      rcases h with ⟨r, r1, h1, tl, r2, h2, hres⟩
      have hl1 := decodeV3ExecRange_len h1
      have hl2 := decodeV3ExecRanges_len n r1 r2 tl h2
      simp only [Option.some.injEq, Prod.mk.injEq] at hres
      rcases hres with ⟨rfl, rfl⟩
      exact ⟨by simp [hl2.1], by omega⟩

def encodeV3Extent (e : V3Extent) : List UInt8 :=
  let base := encodeU32 e.blockIdx ++ encodeU64 e.variantOffset ++ encodeU32 e.length
  if e.filtered then base ++ [1] ++ encodeU32 e.filterBasePos else base ++ [0]

def decodeV3Extent (machine : UInt16) (input : List UInt8) : Option (V3Extent × List UInt8) :=
  Option.bind (decodeU32 input) fun (bIdx, r1) =>
  Option.bind (decodeU64 r1) fun (vOff, r2) =>
  Option.bind (decodeU32 r2) fun (len, r3) =>
  Option.bind (decodeU8 r3) fun (flags, r4) =>
  if flags == 0 then
    some ({ blockIdx := bIdx, variantOffset := vOff, length := len, filtered := false, filterBasePos := 0 }, r4)
  else if flags == 1 && (machine == machineX86_64 || machine == machineAArch64) then
    Option.bind (decodeU32 r4) fun (pos, r5) =>
    some ({ blockIdx := bIdx, variantOffset := vOff, length := len, filtered := true, filterBasePos := pos }, r5)
  else none

theorem decodeV3Extent_encodeV3Extent (machine : UInt16) (e : V3Extent) (rest : List UInt8)
    (hc : e.Canonical machine) :
    decodeV3Extent machine (encodeV3Extent e ++ rest) = some (e, rest) := by
  rcases hc with ⟨hnone, hmach⟩
  cases hf : e.filtered with
  | false =>
      have hpos0 := hnone hf
      simp only [encodeV3Extent, hf, Bool.false_eq_true, ↓reduceIte, List.append_assoc,
        decodeV3Extent]
      rw [decodeU32_encodeU32]; simp only [Option.bind_some]
      rw [decodeU64_encodeU64]; simp only [Option.bind_some]
      rw [decodeU32_encodeU32]; simp only [Option.bind_some]
      simp only [List.cons_append, List.nil_append, decodeU8, Option.bind_some, beq_self_eq_true, ↓reduceIte]
      cases e; simp_all
  | true =>
      have hm := hmach hf
      have hmchk : (machine == machineX86_64 || machine == machineAArch64) = true := by
        rcases hm with rfl | rfl <;> simp [machineX86_64, machineAArch64]
      simp only [encodeV3Extent, hf, ↓reduceIte, List.append_assoc, decodeV3Extent]
      rw [decodeU32_encodeU32]; simp only [Option.bind_some]
      rw [decodeU64_encodeU64]; simp only [Option.bind_some]
      rw [decodeU32_encodeU32]; simp only [Option.bind_some]
      simp only [List.cons_append, List.nil_append, decodeU8, Option.bind_some]
      have hne0 : ((1 : UInt8) == 0) = false := by decide
      simp only [hne0, Bool.false_eq_true, ↓reduceIte, beq_self_eq_true, Bool.true_and, hmchk]
      rw [decodeU32_encodeU32]; simp only [Option.bind_some]
      cases e; simp_all

def encodeV3Extents : List V3Extent → List UInt8
  | [] => []
  | e :: es => encodeV3Extent e ++ encodeV3Extents es

def decodeV3Extents (machine : UInt16) : Nat → List UInt8 → Option (List V3Extent × List UInt8)
  | 0, rest => some ([], rest)
  | n + 1, input =>
      Option.bind (decodeV3Extent machine input) fun (e, r1) =>
      Option.bind (decodeV3Extents machine n r1) fun (es, r2) =>
      some (e :: es, r2)

theorem decodeV3Extents_encodeV3Extents (machine : UInt16) (es : List V3Extent) (rest : List UInt8)
    (hc : ∀ e ∈ es, e.Canonical machine) :
    decodeV3Extents machine es.length (encodeV3Extents es ++ rest) = some (es, rest) := by
  induction es with
  | nil => simp [encodeV3Extents, decodeV3Extents]
  | cons e tl ih =>
      simp only [encodeV3Extents, List.length_cons, decodeV3Extents, List.append_assoc]
      rw [decodeV3Extent_encodeV3Extent machine e _ (hc e (by simp))]; simp only [Option.bind_some]
      rw [ih (fun x hx => hc x (by simp [hx]))]; rfl

def encodeV3VariantHeader (v : V3VariantMeta) : Option (List UInt8) :=
  if 0 < v.level.length && v.level.length < 256 then
    Option.bind (encodeFixed32 v.origSHA256) fun shaBytes =>
    let vFlag : UInt8 := if v.filtered then 1 else 0
    some (encodeBytes1 v.level ++ [vFlag] ++ encodeU64 v.uncompressedSize ++ shaBytes)
  else none

def decodeV3VariantHeader (input : List UInt8) : Option ((List UInt8 × Bool × UInt64 × List UInt8) × List UInt8) :=
  Option.bind (decodeBytes1 input) fun (lvl, r1) =>
  if lvl.isEmpty then none else
  Option.bind (decodeU8 r1) fun (vFlag, r2) =>
  if vFlag != 0 && vFlag != 1 then none else
  Option.bind (decodeU64 r2) fun (uSize, r3) =>
  Option.bind (decodeFixed32 r3) fun (origSha, r4) =>
  some ((lvl, vFlag == 1, uSize, origSha), r4)

theorem decodeV3VariantHeader_encodeV3VariantHeader (v : V3VariantMeta) (bs rest : List UInt8)
    (hlvlPos : 0 < v.level.length) (hlvlMax : v.level.length < 256)
    (henc : encodeV3VariantHeader v = some bs) :
    decodeV3VariantHeader (bs ++ rest) = some ((v.level, v.filtered, v.uncompressedSize, v.origSHA256), rest) := by
  have hcond : (0 < v.level.length && v.level.length < 256) = true := by simp [hlvlPos, hlvlMax]
  simp only [encodeV3VariantHeader, hcond, ↓reduceIte, Option.bind_eq_some_iff, Option.some.injEq] at henc
  rcases henc with ⟨shaBytes, hshaEnc, rfl⟩
  have hlvlNE : v.level.isEmpty = false := by
    cases h : v.level with
    | nil => simp [h] at hlvlPos
    | cons _ _ => rfl
  have hvf : ((if v.filtered then (1 : UInt8) else 0) != 0 &&
      (if v.filtered then (1 : UInt8) else 0) != 1) = false := by
    cases v.filtered <;> decide
  have hfEq : ((if v.filtered then (1 : UInt8) else 0) == 1) = v.filtered := by
    cases v.filtered <;> decide
  simp only [decodeV3VariantHeader, List.append_assoc]
  rw [decodeBytes1_encodeBytes1 _ _ hlvlMax]; simp only [Option.bind_some, hlvlNE, Bool.false_eq_true, ↓reduceIte]
  simp only [List.cons_append, List.nil_append, decodeU8, Option.bind_some, hvf, Bool.false_eq_true, ↓reduceIte]
  rw [decodeU64_encodeU64]; simp only [Option.bind_some]
  rw [decodeFixed32_encodeFixed32 v.origSHA256 _ shaBytes hshaEnc]; simp only [Option.bind_some, hfEq]

def encodeV3Variant (v : V3VariantMeta) : Option (List UInt8) :=
  if v.execRanges.length < UInt32.size && !v.extents.isEmpty && v.extents.length < UInt32.size then
    Option.bind (encodeV3VariantHeader v) fun hdrBytes =>
    some (
      hdrBytes ++
      encodeU32 (UInt32.ofNat v.execRanges.length) ++
      encodeV3ExecRanges v.execRanges ++
      encodeU32 (UInt32.ofNat v.extents.length) ++
      encodeV3Extents v.extents
    )
  else none

def decodeV3Variant (machine : UInt16) (input : List UInt8) : Option (V3VariantMeta × List UInt8) :=
  Option.bind (decodeV3VariantHeader input) fun ((lvl, flt, uSize, origSha), r4) =>
  Option.bind (decodeU32 r4) fun (rc, r5) =>
  Option.bind (decodeV3ExecRanges rc.toNat r5) fun (ranges, r6) =>
  Option.bind (decodeU32 r6) fun (ec, r7) =>
  if ec == 0 then none else
  Option.bind (decodeV3Extents machine ec.toNat r7) fun (exts, r8) =>
  some ({
    level := lvl,
    filtered := flt,
    uncompressedSize := uSize,
    origSHA256 := origSha,
    execRanges := ranges,
    extents := exts
  }, r8)

private theorem bind_some_step {α β : Type} {x : Option α} {a : α} {f : α → Option β} {y : Option β}
    (hx : x = some a) (hf : f a = y) : Option.bind x f = y := by
  rw [hx]; exact hf

private theorem if_false_eq_true_step {α : Type} {b : Bool} {t e y : α}
    (hb : b = false) (he : e = y) : (if b = true then t else e) = y := by
  rw [hb]; simp [he]

theorem decodeV3Variant_encodeV3Variant (machine : UInt16) (v : V3VariantMeta) (bs rest : List UInt8)
    (hc : v.Canonical machine) (henc : encodeV3Variant v = some bs) :
    decodeV3Variant machine (bs ++ rest) = some (v, rest) := by
  rcases hc with ⟨hlvlPos, hlvlMax, _, hrngMax, hextNE, hextMax, hexts⟩
  have hextNotEmpty : (!v.extents.isEmpty) = true := by simpa using hextNE
  have hcond : (v.execRanges.length < UInt32.size && !v.extents.isEmpty && v.extents.length < UInt32.size) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨⟨hrngMax, hextNotEmpty⟩, hextMax⟩
  simp only [encodeV3Variant, hcond, ↓reduceIte, Option.bind_eq_some_iff, Option.some.injEq] at henc
  rcases henc with ⟨hdrBytes, hhdrEnc, rfl⟩
  unfold decodeV3Variant
  have hcat :
      hdrBytes ++ encodeU32 (UInt32.ofNat v.execRanges.length) ++ encodeV3ExecRanges v.execRanges ++
        encodeU32 (UInt32.ofNat v.extents.length) ++ encodeV3Extents v.extents ++ rest =
      hdrBytes ++ (encodeU32 (UInt32.ofNat v.execRanges.length) ++ (encodeV3ExecRanges v.execRanges ++
        (encodeU32 (UInt32.ofNat v.extents.length) ++ (encodeV3Extents v.extents ++ rest)))) := by
    simp only [List.append_assoc]
  rw [hcat]
  refine bind_some_step (decodeV3VariantHeader_encodeV3VariantHeader v hdrBytes _ hlvlPos hlvlMax hhdrEnc) ?_
  dsimp only
  refine bind_some_step (decodeU32_encodeU32 _ _) ?_
  dsimp only
  rw [u32_ofNat_toNat hrngMax]
  refine bind_some_step (decodeV3ExecRanges_encodeV3ExecRanges v.execRanges _) ?_
  dsimp only
  refine bind_some_step (decodeU32_encodeU32 _ _) ?_
  dsimp only
  refine if_false_eq_true_step (u32_ofNat_ne_zero (list_pos_of_not_isEmpty hextNotEmpty) hextMax) ?_
  rw [u32_ofNat_toNat hextMax]
  refine bind_some_step (decodeV3Extents_encodeV3Extents machine v.extents rest hexts) ?_
  rfl

def encodeV3Variants : List V3VariantMeta → Option (List UInt8)
  | [] => some []
  | v :: vs =>
      match encodeV3Variant v, encodeV3Variants vs with
      | some eb, some ebs => some (eb ++ ebs)
      | _, _ => none

def decodeV3Variants (machine : UInt16) : Nat → List UInt8 → Option (List V3VariantMeta × List UInt8)
  | 0, rest => some ([], rest)
  | n + 1, input =>
      Option.bind (decodeV3Variant machine input) fun (v, r1) =>
      Option.bind (decodeV3Variants machine n r1) fun (vs, r2) =>
      some (v :: vs, r2)

theorem decodeV3Variants_encodeV3Variants (machine : UInt16) (vs : List V3VariantMeta)
    (payload rest : List UInt8)
    (hc : ∀ v ∈ vs, v.Canonical machine) (henc : encodeV3Variants vs = some payload) :
    decodeV3Variants machine vs.length (payload ++ rest) = some (vs, rest) := by
  induction vs generalizing payload with
  | nil =>
      simp [encodeV3Variants] at henc
      subst henc
      simp [decodeV3Variants]
  | cons v tl ih =>
      simp only [encodeV3Variants] at henc
      cases hv : encodeV3Variant v with
      | none => simp [hv] at henc
      | some ev =>
          cases htl : encodeV3Variants tl with
          | none => simp [hv, htl] at henc
          | some etl =>
              simp only [hv, htl, Option.some.injEq] at henc
              subst henc
              simp only [List.length_cons, decodeV3Variants, List.append_assoc]
              rw [decodeV3Variant_encodeV3Variant machine v ev (etl ++ rest) (hc v (by simp)) hv]
              simp only [Option.bind_some]
              rw [ih etl (fun w hw => hc w (by simp [hw])) htl]
              rfl

def encodeV3DictHeader (idx : V3Index) : Option (List UInt8) :=
  if idx.hasDict then
    Option.bind (encodeFixed32 idx.dictSHA256) fun dsha =>
    some (encodeU64 idx.dictOffset ++ encodeU32 idx.dictSize ++ encodeU32 idx.dictID ++ dsha)
  else if idx.dictOffset == 0 && idx.dictSize == 0 && idx.dictID == 0 && idx.dictSHA256.isEmpty then
    some []
  else none

def decodeV3DictHeader (hasDict : Bool) (input : List UInt8) :
    Option ((UInt64 × UInt32 × UInt32 × List UInt8) × List UInt8) :=
  if hasDict then
    Option.bind (decodeU64 input) fun (doff, r1) =>
    Option.bind (decodeU32 r1) fun (dsz, r2) =>
    Option.bind (decodeU32 r2) fun (did, r3) =>
    Option.bind (decodeFixed32 r3) fun (dsha, r4) =>
    some ((doff, dsz, did, dsha), r4)
  else
    some ((0, 0, 0, []), input)

theorem decodeV3DictHeader_encodeV3DictHeader (idx : V3Index) (payload rest : List UInt8)
    (henc : encodeV3DictHeader idx = some payload) :
    decodeV3DictHeader idx.hasDict (payload ++ rest) =
      some ((idx.dictOffset, idx.dictSize, idx.dictID, idx.dictSHA256), rest) := by
  by_cases hd : idx.hasDict = true
  · simp only [encodeV3DictHeader, hd, ↓reduceIte, Option.bind_eq_some_iff, Option.some.injEq] at henc
    rcases henc with ⟨dsha, hdsha, rfl⟩
    simp only [decodeV3DictHeader, hd, ↓reduceIte, List.append_assoc]
    rw [decodeU64_encodeU64]; simp only [Option.bind_some]
    rw [decodeU32_encodeU32]; simp only [Option.bind_some]
    rw [decodeU32_encodeU32]; simp only [Option.bind_some]
    rw [decodeFixed32_encodeFixed32 idx.dictSHA256 rest dsha hdsha]
    rfl
  · have hdF : idx.hasDict = false := by cases h : idx.hasDict <;> simp_all
    simp only [encodeV3DictHeader, hdF, Bool.false_eq_true, ↓reduceIte] at henc
    split at henc
    · rename_i hzero
      simp only [Bool.and_eq_true, beq_iff_eq, List.isEmpty_iff_length_eq_zero] at hzero
      rcases hzero with ⟨⟨⟨ho, hs⟩, hi⟩, hsha⟩
      simp only [Option.some.injEq] at henc
      subst henc
      have hshaNil : idx.dictSHA256 = [] := List.eq_nil_of_length_eq_zero (by
        cases h : idx.dictSHA256 <;> simp_all)
      simp only [decodeV3DictHeader, hdF, Bool.false_eq_true, ↓reduceIte, List.nil_append, ho, hs, hi, hshaNil]
    · contradiction

private theorem magic_prefix_props (rest : List UInt8) :
    ¬((indexMagicV3 ++ rest).length < 4) ∧
    (indexMagicV3 ++ rest).take 4 = indexMagicV3 ∧
    (indexMagicV3 ++ rest).drop 4 = rest := by
  refine ⟨?_, ?_, ?_⟩
  · simp [indexMagicV3]
  · simp [indexMagicV3]
  · simp [indexMagicV3]

structure V3MetaHeader where
  version     : UInt16
  appName     : List UInt8
  targetOS    : List UInt8
  targetArch  : List UInt8
  createdUnix : UInt64
  machine     : UInt16
  hasDict     : Bool
  deriving DecidableEq, Repr

def encodeV3MetaHeader (hdr : V3MetaHeader) : Option (List UInt8) :=
  if hdr.version == formatVersion3 &&
      hdr.appName.length < 65536 &&
      0 < hdr.targetOS.length && hdr.targetOS.length < 256 &&
      0 < hdr.targetArch.length && hdr.targetArch.length < 256 &&
      (hdr.machine == machineNone || hdr.machine == machineX86_64 || hdr.machine == machineAArch64) then
    let flags : UInt8 := if hdr.hasDict then 1 else 0
    some (
      indexMagicV3 ++
      encodeU16 hdr.version ++
      encodeBytes2 hdr.appName ++
      encodeBytes1 hdr.targetOS ++
      encodeBytes1 hdr.targetArch ++
      encodeU64 hdr.createdUnix ++
      encodeU16 hdr.machine ++
      [flags]
    )
  else none

def decodeV3MetaHeader (data : List UInt8) : Option (V3MetaHeader × List UInt8) :=
  if data.length < 4 then none
  else if data.take 4 != indexMagicV3 then none
  else
    Option.bind (decodeU16 (data.drop 4)) fun (ver, r1) =>
    if ver != formatVersion3 then none else
    Option.bind (decodeBytes2 r1) fun (app, r2) =>
    Option.bind (decodeBytes1 r2) fun (tos, r3) =>
    if tos.isEmpty then none else
    Option.bind (decodeBytes1 r3) fun (tarch, r4) =>
    if tarch.isEmpty then none else
    Option.bind (decodeU64 r4) fun (cu, r5) =>
    Option.bind (decodeU16 r5) fun (mach, r6) =>
    if !(mach == machineNone || mach == machineX86_64 || mach == machineAArch64) then none else
    Option.bind (decodeU8 r6) fun (flags, r7) =>
    if flags != 0 && flags != 1 then none else
    some ({
      version := ver,
      appName := app,
      targetOS := tos,
      targetArch := tarch,
      createdUnix := cu,
      machine := mach,
      hasDict := flags == 1
    }, r7)

theorem decodeV3MetaHeader_encodeV3MetaHeader (hdr : V3MetaHeader) (hdrBytes rest : List UInt8)
    (henc : encodeV3MetaHeader hdr = some hdrBytes) :
    decodeV3MetaHeader (hdrBytes ++ rest) = some (hdr, rest) := by
  rcases hdr with ⟨ver, app, tos, tarch, cu, mach, hd⟩
  simp only [encodeV3MetaHeader] at henc
  split at henc
  · rename_i hcond
    simp only [Option.some.injEq] at henc
    subst henc
    simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hcond
    rcases hcond with ⟨⟨⟨⟨⟨⟨hver, happ⟩, hosPos⟩, hosMax⟩, harchPos⟩, harchMax⟩, hmachB⟩
    subst hver
    have hosNE : tos.isEmpty = false := by cases h : tos <;> simp_all
    have harchNE : tarch.isEmpty = false := by cases h : tarch <;> simp_all
    have hflBad : ((if hd then (1 : UInt8) else 0) != 0 && (if hd then (1 : UInt8) else 0) != 1) = false := by
      cases hd <;> decide
    have hflDict : ((if hd then (1 : UInt8) else 0) == 1) = hd := by
      cases hd <;> decide
    obtain ⟨hlen, htake, hdrop⟩ := magic_prefix_props (encodeU16 formatVersion3 ++ (encodeBytes2 app ++
      (encodeBytes1 tos ++ (encodeBytes1 tarch ++ (encodeU64 cu ++ (encodeU16 mach ++
      ([if hd then 1 else 0] ++ rest)))))))
    have htakeNe : (indexMagicV3 != indexMagicV3) = false := by decide
    simp only [decodeV3MetaHeader, List.append_assoc]
    simp only [hlen, ↓reduceIte, htake, htakeNe, Bool.false_eq_true, hdrop]
    rw [decodeU16_encodeU16]; simp only [Option.bind_some, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
    rw [decodeBytes2_encodeBytes2 _ _ happ]; simp only [Option.bind_some]
    rw [decodeBytes1_encodeBytes1 _ _ hosMax]; simp only [Option.bind_some, hosNE, Bool.false_eq_true, ↓reduceIte]
    rw [decodeBytes1_encodeBytes1 _ _ harchMax]; simp only [Option.bind_some, harchNE, Bool.false_eq_true, ↓reduceIte]
    rw [decodeU64_encodeU64]; simp only [Option.bind_some]
    rw [decodeU16_encodeU16]; simp only [Option.bind_some]
    have hmachNot : (!(mach == machineNone || mach == machineX86_64 || mach == machineAArch64)) = false := by
      simp [hmachB]
    simp only [hmachNot, Bool.false_eq_true, ↓reduceIte]
    simp only [List.cons_append, List.nil_append, decodeU8, Option.bind_some, hflBad, Bool.false_eq_true, ↓reduceIte, hflDict]
  · contradiction

def idxMetaHeader (idx : V3Index) : V3MetaHeader :=
  { version := idx.version, appName := idx.appName, targetOS := idx.targetOS,
    targetArch := idx.targetArch, createdUnix := idx.createdUnix, machine := idx.machine, hasDict := idx.hasDict }

def marshalV3Index (idx : V3Index) : Option (List UInt8) :=
  if !idx.blocks.isEmpty && idx.blocks.length < UInt32.size &&
      !idx.variants.isEmpty && idx.variants.length < UInt32.size then
    Option.bind (encodeV3MetaHeader (idxMetaHeader idx)) fun hdrBytes =>
    Option.bind (encodeV3DictHeader idx) fun dictBytes =>
    Option.bind (encodeV3Blocks idx.blocks) fun blkBytes =>
    Option.bind (encodeV3Variants idx.variants) fun varBytes =>
    some (
      hdrBytes ++
      dictBytes ++
      encodeU32 (UInt32.ofNat idx.blocks.length) ++
      blkBytes ++
      encodeU32 (UInt32.ofNat idx.variants.length) ++
      varBytes
    )
  else none

def unmarshalV3IndexPrefix (data : List UInt8) : Option (V3Index × List UInt8) :=
  Option.bind (decodeV3MetaHeader data) fun (hdr, r1) =>
  Option.bind (decodeV3DictHeader hdr.hasDict r1) fun ((doff, dsz, did, dsha), r2) =>
  Option.bind (decodeU32 r2) fun (bc, r3) =>
  if bc == 0 then none else
  Option.bind (decodeV3Blocks bc.toNat r3) fun (blks, r4) =>
  Option.bind (decodeU32 r4) fun (vc, r5) =>
  if vc == 0 then none else
  Option.bind (decodeV3Variants hdr.machine vc.toNat r5) fun (vars, trailing) =>
  some ({
    version := hdr.version,
    appName := hdr.appName,
    targetOS := hdr.targetOS,
    targetArch := hdr.targetArch,
    createdUnix := hdr.createdUnix,
    machine := hdr.machine,
    hasDict := hdr.hasDict,
    dictOffset := doff,
    dictSize := dsz,
    dictID := did,
    dictSHA256 := dsha,
    blocks := blks,
    variants := vars
  }, trailing)

def unmarshalV3Index (data : List UInt8) : Option V3Index :=
  Option.bind (unmarshalV3IndexPrefix data) fun (idx, trailing) =>
  if trailing.isEmpty then some idx else none

private theorem unmarshalV3IndexPrefix_marshalV3Index (idx : V3Index) (data rest : List UInt8)
    (hc : idx.Canonical) (hm : marshalV3Index idx = some data) :
    unmarshalV3IndexPrefix (data ++ rest) = some (idx, rest) := by
  have hblkNE := hc.2.2.2.2.2.2.2.2.1
  have hblkMax := hc.2.2.2.2.2.2.2.2.2.1
  have hvarNE := hc.2.2.2.2.2.2.2.2.2.2.1
  have hvarMax := hc.2.2.2.2.2.2.2.2.2.2.2.1
  have hvars := hc.2.2.2.2.2.2.2.2.2.2.2.2.2
  have hcond : (!idx.blocks.isEmpty && idx.blocks.length < UInt32.size &&
      !idx.variants.isEmpty && idx.variants.length < UInt32.size) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨⟨⟨hblkNE, hblkMax⟩, hvarNE⟩, hvarMax⟩
  simp only [marshalV3Index, hcond, ↓reduceIte, Option.bind_eq_some_iff, Option.some.injEq] at hm
  rcases hm with ⟨hdrBytes, hhdrEnc, dictBytes, hdictEnc, blkBytes, hblkEnc, varBytes, hvarEnc, rfl⟩
  unfold unmarshalV3IndexPrefix
  have hcat :
      hdrBytes ++ dictBytes ++ encodeU32 (UInt32.ofNat idx.blocks.length) ++ blkBytes ++
        encodeU32 (UInt32.ofNat idx.variants.length) ++ varBytes ++ rest =
      hdrBytes ++ (dictBytes ++ (encodeU32 (UInt32.ofNat idx.blocks.length) ++ (blkBytes ++
        (encodeU32 (UInt32.ofNat idx.variants.length) ++ (varBytes ++ rest))))) := by
    simp only [List.append_assoc]
  rw [hcat]
  refine bind_some_step (decodeV3MetaHeader_encodeV3MetaHeader (idxMetaHeader idx) hdrBytes _ hhdrEnc) ?_
  dsimp only [idxMetaHeader]
  refine bind_some_step (decodeV3DictHeader_encodeV3DictHeader idx dictBytes _ hdictEnc) ?_
  dsimp only
  refine bind_some_step (decodeU32_encodeU32 _ _) ?_
  dsimp only
  refine if_false_eq_true_step (u32_ofNat_ne_zero (list_pos_of_not_isEmpty hblkNE) hblkMax) ?_
  rw [u32_ofNat_toNat hblkMax]
  refine bind_some_step (decodeV3Blocks_encodeV3Blocks idx.blocks blkBytes _ hblkEnc) ?_
  dsimp only
  refine bind_some_step (decodeU32_encodeU32 _ _) ?_
  dsimp only
  refine if_false_eq_true_step (u32_ofNat_ne_zero (list_pos_of_not_isEmpty hvarNE) hvarMax) ?_
  rw [u32_ofNat_toNat hvarMax]
  refine bind_some_step (decodeV3Variants_encodeV3Variants idx.machine idx.variants varBytes rest hvars hvarEnc) ?_
  rfl

theorem marshal_unmarshal_roundtrip (idx : V3Index) (data : List UInt8)
    (hc : idx.Canonical) (hm : marshalV3Index idx = some data) :
    unmarshalV3Index data = some idx := by
  have hpre := unmarshalV3IndexPrefix_marshalV3Index idx data [] hc hm
  rw [List.append_nil] at hpre
  simp [unmarshalV3Index, hpre]

theorem unmarshal_rejects_trailing_bytes (idx : V3Index) (data suffix : List UInt8)
    (hc : idx.Canonical) (hm : marshalV3Index idx = some data) (hsuf : suffix ≠ []) :
    unmarshalV3Index (data ++ suffix) = none := by
  have hpre := unmarshalV3IndexPrefix_marshalV3Index idx data suffix hc hm
  cases suffix with
  | nil => exact absurd rfl hsuf
  | cons _ _ => simp [unmarshalV3Index, hpre]

/-! ### Block Pool Disjointness & Contiguous Variant Extent Coverage (`LAW-LEAN-07`) -/

def validateV3BlockSeq (indexOffset : Nat) : List V3BlockMeta → Nat → Bool
  | [], _ => true
  | b :: bs, lastEnd =>
      let off := b.offset.toNat
      let csz := b.compressedSize.toNat
      let rsz := b.rawSize.toNat
      let codecOK := match b.codec with | .none => csz == rsz | _ => true
      (0 < csz) && (0 < rsz) && (rsz ≤ v3MaxBlockRawSize) &&
      codecOK &&
      (off ≤ indexOffset) && (csz ≤ indexOffset - off) &&
      (lastEnd ≤ off) &&
      (b.sha256.length == 32) &&
      validateV3BlockSeq indexOffset bs (off + csz)

theorem validateV3BlockSeq_sound (indexOffset : Nat) (bs : List V3BlockMeta) (lastEnd : Nat)
    (h : validateV3BlockSeq indexOffset bs lastEnd = true) :
    (∀ b ∈ bs, IntervalInBounds b.offset.toNat b.compressedSize.toNat indexOffset ∧
      (b.codec = .none → b.compressedSize = b.rawSize)) ∧
    OrderedDisjointSeq (bs.map (fun b => (b.offset.toNat, b.compressedSize.toNat))) lastEnd := by
  induction bs generalizing lastEnd with
  | nil => simp [OrderedDisjointSeq]
  | cons b tl ih =>
      simp only [validateV3BlockSeq, Bool.and_eq_true, decide_eq_true_eq] at h
      rcases h with ⟨⟨⟨⟨⟨⟨⟨⟨hcsz, hrsz⟩, _⟩, hcod⟩, hoff⟩, hcbound⟩, hlast⟩, _⟩, hrest⟩
      have htail := ih (b.offset.toNat + b.compressedSize.toNat) hrest
      have hnoneEq : b.codec = .none → b.compressedSize = b.rawSize := by
        intro hcnone
        simp only [hcnone, beq_iff_eq] at hcod
        exact UInt32.toNat_inj.mp hcod
      refine ⟨?_, ?_⟩
      · intro w hw
        simp only [List.mem_cons] at hw
        rcases hw with rfl | hw
        · exact ⟨⟨hcsz, by omega⟩, hnoneEq⟩
        · exact htail.1 w hw
      · simp only [List.map_cons, OrderedDisjointSeq]
        exact ⟨hlast, hcsz, htail.2⟩

def validateV3ExtentSeq (blocks : List V3BlockMeta) (uSize : Nat) : List V3Extent → Nat → Bool
  | [], expectedOff => expectedOff == uSize
  | e :: es, expectedOff =>
      let idx := e.blockIdx.toNat
      let off := e.variantOffset.toNat
      let len := e.length.toNat
      match blocks[idx]? with
      | none => false
      | some blk =>
          (len == blk.rawSize.toNat) &&
          (off == expectedOff) &&
          (off ≤ uSize) &&
          (len ≤ uSize - off) &&
          validateV3ExtentSeq blocks uSize es (off + len)

def ExtentsPartition (blocks : List V3BlockMeta) (uSize : Nat) : List V3Extent → Nat → Prop
  | [], expectedOff => expectedOff = uSize
  | e :: es, expectedOff =>
      ∃ blk, blocks[e.blockIdx.toNat]? = some blk ∧
        e.length = blk.rawSize ∧
        e.variantOffset.toNat = expectedOff ∧
        expectedOff + e.length.toNat ≤ uSize ∧
        ExtentsPartition blocks uSize es (expectedOff + e.length.toNat)

theorem validateV3Extents_exact_coverage (blocks : List V3BlockMeta) (uSize : Nat)
    (es : List V3Extent) (expectedOff : Nat)
    (h : validateV3ExtentSeq blocks uSize es expectedOff = true) :
    ExtentsPartition blocks uSize es expectedOff := by
  induction es generalizing expectedOff with
  | nil =>
      simpa [validateV3ExtentSeq, ExtentsPartition] using h
  | cons e tl ih =>
      simp only [validateV3ExtentSeq] at h
      cases hblk : blocks[e.blockIdx.toNat]? with
      | none => simp [hblk] at h
      | some blk =>
          rw [hblk] at h
          simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
          rcases h with ⟨⟨⟨⟨hlen, hoff⟩, hubnd⟩, hlubnd⟩, htail⟩
          refine ⟨blk, hblk, UInt32.toNat_inj.mp hlen, hoff, by omega, ?_⟩
          have hsub := ih (e.variantOffset.toNat + e.length.toNat) htail
          simpa [hoff] using hsub

/-! ### Format v3 `trim` Block-Pool Compaction & Extent Reindexing (`SPEC-0010` / `REQ-0010-09`) -/

def isBlockUsed (v : V3VariantMeta) (oldIdx : Nat) : Bool :=
  v.extents.any (fun e => e.blockIdx.toNat == oldIdx)

def compactIndexedBlocksAux (v : V3VariantMeta) (oldIdx nextNewIdx : Nat) :
    List V3BlockMeta → List V3BlockMeta × List (Nat × Nat)
  | [] => ([], [])
  | blk :: rest =>
      if isBlockUsed v oldIdx then
        let (blks', map') := compactIndexedBlocksAux v (oldIdx + 1) (nextNewIdx + 1) rest
        (blk :: blks', (oldIdx, nextNewIdx) :: map')
      else
        compactIndexedBlocksAux v (oldIdx + 1) nextNewIdx rest

def lookupCompactIdx : List (Nat × Nat) → Nat → Option Nat
  | [], _ => none
  | (o, n) :: rest, target => if o == target then some n else lookupCompactIdx rest target

theorem compactIndexedBlocksAux_spec (v : V3VariantMeta) :
    ∀ (rest : List V3BlockMeta) (oldIdx nextNewIdx : Nat) (k : Nat) (blk : V3BlockMeta),
      rest[k]? = some blk →
      isBlockUsed v (oldIdx + k) = true →
      ∃ newIdx,
        lookupCompactIdx (compactIndexedBlocksAux v oldIdx nextNewIdx rest).2 (oldIdx + k) = some newIdx ∧
        nextNewIdx ≤ newIdx ∧
        newIdx < nextNewIdx + (compactIndexedBlocksAux v oldIdx nextNewIdx rest).1.length ∧
        (compactIndexedBlocksAux v oldIdx nextNewIdx rest).1[newIdx - nextNewIdx]? = some blk := by
  intro rest
  induction rest with
  | nil =>
      intro _ _ k _ hget _
      cases k <;> simp at hget
  | cons b tl ih =>
      intro oldIdx nextNewIdx k blk hget hused
      cases k with
      | zero =>
          simp only [List.getElem?_cons_zero, Option.some.injEq] at hget
          subst hget
          have hused0 : isBlockUsed v oldIdx = true := by simpa using hused
          simp only [compactIndexedBlocksAux, hused0, ↓reduceIte, lookupCompactIdx, List.length_cons]
          exact ⟨nextNewIdx, by simp, Nat.le_refl _, by omega, by simp⟩
      | succ k' =>
          simp only [List.getElem?_cons_succ] at hget
          have hused' : isBlockUsed v ((oldIdx + 1) + k') = true := by
            simpa [Nat.add_assoc, Nat.add_comm 1 k'] using hused
          by_cases hu : isBlockUsed v oldIdx = true
          · have hih := ih (oldIdx + 1) (nextNewIdx + 1) k' blk hget hused'
            rcases hih with ⟨newIdx, hlook, hge, hlt, hgetNew⟩
            have hne : (oldIdx == oldIdx + (k' + 1)) = false := by
              simp
            simp only [compactIndexedBlocksAux, hu, ↓reduceIte, lookupCompactIdx, hne,
              Bool.false_eq_true, List.length_cons]
            have hidxEq : oldIdx + (k' + 1) = (oldIdx + 1) + k' := by omega
            refine ⟨newIdx, by rw [hidxEq]; exact hlook, by omega, by omega, ?_⟩
            have hsub : newIdx - nextNewIdx = (newIdx - (nextNewIdx + 1)) + 1 := by omega
            rw [hsub]
            simpa using hgetNew
          · have huF : isBlockUsed v oldIdx = false := by cases h : isBlockUsed v oldIdx <;> simp_all
            have hih := ih (oldIdx + 1) nextNewIdx k' blk hget hused'
            rcases hih with ⟨newIdx, hlook, hge, hlt, hgetNew⟩
            simp only [compactIndexedBlocksAux, huF, Bool.false_eq_true, ↓reduceIte]
            have hidxEq : oldIdx + (k' + 1) = (oldIdx + 1) + k' := by omega
            refine ⟨newIdx, by rw [hidxEq]; exact hlook, hge, hlt, hgetNew⟩

def compactBlockPool (blocks : List V3BlockMeta) (v : V3VariantMeta) :
    List V3BlockMeta × Option (List V3Extent) :=
  let (kept, idxMap) := compactIndexedBlocksAux v 0 0 blocks
  let reindexed := v.extents.mapM fun e =>
    Option.map (fun ni => { e with blockIdx := UInt32.ofNat ni }) (lookupCompactIdx idxMap e.blockIdx.toNat)
  (kept, reindexed)

private theorem isBlockUsed_of_mem_extents (v : V3VariantMeta) {e : V3Extent} (he : e ∈ v.extents) :
    isBlockUsed v e.blockIdx.toNat = true := by
  simp only [isBlockUsed, List.any_eq_true]
  exact ⟨e, he, by simp⟩

private theorem mapM_reindex_of_all {extents : List V3Extent} {idxMap : List (Nat × Nat)}
    (hall : ∀ e ∈ extents, ∃ ni, lookupCompactIdx idxMap e.blockIdx.toNat = some ni) :
    ∃ es', (extents.mapM fun e =>
      Option.map (fun ni => { e with blockIdx := UInt32.ofNat ni }) (lookupCompactIdx idxMap e.blockIdx.toNat)) = some es' ∧
      es'.length = extents.length ∧
      ∀ e' ∈ es', ∃ e ∈ extents, ∃ ni, lookupCompactIdx idxMap e.blockIdx.toNat = some ni ∧
        e' = { e with blockIdx := UInt32.ofNat ni } := by
  induction extents with
  | nil => exact ⟨[], by simp⟩
  | cons e tl ih =>
      obtain ⟨ni, hni⟩ := hall e (by simp)
      obtain ⟨es', hes', hlen, hmem⟩ := ih (fun x hx => hall x (by simp [hx]))
      refine ⟨{ e with blockIdx := UInt32.ofNat ni } :: es', ?_, by simp [hlen], ?_⟩
      · simp [List.mapM_cons, hni, hes']
      · intro e' he'
        simp only [List.mem_cons] at he'
        rcases he' with rfl | he'
        · exact ⟨e, by simp, ni, hni, rfl⟩
        · obtain ⟨orig, horig, nj, hnj, hrec⟩ := hmem e' he'
          exact ⟨orig, by simp [horig], nj, hnj, hrec⟩

theorem compactBlockPool_preserves_blocks_and_reindexes
    (blocks : List V3BlockMeta) (v : V3VariantMeta)
    (hbnd : blocks.length < UInt32.size)
    (href : ∀ e ∈ v.extents, e.blockIdx.toNat < blocks.length) :
    ∃ es', (compactBlockPool blocks v).2 = some es' ∧
      (compactBlockPool blocks v).1.length ≤ blocks.length ∧
      ∀ e' ∈ es', ∃ blk,
        (compactBlockPool blocks v).1[e'.blockIdx.toNat]? = some blk ∧
        blocks[e'.blockIdx.toNat]? ≠ none ∧
        ∃ e ∈ v.extents, e'.length = e.length ∧ e'.variantOffset = e.variantOffset ∧
          e'.filtered = e.filtered ∧ e'.filterBasePos = e.filterBasePos ∧
          blocks[e.blockIdx.toNat]? = some blk := by
  have hall : ∀ e ∈ v.extents, ∃ newIdx,
      lookupCompactIdx (compactIndexedBlocksAux v 0 0 blocks).2 e.blockIdx.toNat = some newIdx ∧
      newIdx < (compactIndexedBlocksAux v 0 0 blocks).1.length ∧
      ∃ blk, blocks[e.blockIdx.toNat]? = some blk ∧
        (compactIndexedBlocksAux v 0 0 blocks).1[newIdx]? = some blk := by
    intro e he
    have hk := href e he
    have hget : blocks[e.blockIdx.toNat]? = some blocks[e.blockIdx.toNat] :=
      List.getElem?_eq_getElem hk
    have hu : isBlockUsed v (0 + e.blockIdx.toNat) = true := by
      simpa using isBlockUsed_of_mem_extents v he
    obtain ⟨newIdx, hlook, _, hlt, hgetNew⟩ :=
      compactIndexedBlocksAux_spec v blocks 0 0 e.blockIdx.toNat blocks[e.blockIdx.toNat] hget hu
    exact ⟨newIdx, by simpa using hlook, by simpa using hlt, blocks[e.blockIdx.toNat], hget, by simpa using hgetNew⟩
  have hcompLen : ∀ (xs : List V3BlockMeta) (o n : Nat),
      (compactIndexedBlocksAux v o n xs).1.length ≤ xs.length := by
    intro xs
    induction xs with
    | nil => intro o n; simp [compactIndexedBlocksAux]
    | cons x xtl xih =>
        intro o n
        by_cases hxu : isBlockUsed v o = true
        · simp only [compactIndexedBlocksAux, hxu, ↓reduceIte, List.length_cons]
          exact Nat.succ_le_succ (xih (o + 1) (n + 1))
        · have hxF : isBlockUsed v o = false := by cases h : isBlockUsed v o <;> simp_all
          simp only [compactIndexedBlocksAux, hxF, Bool.false_eq_true, ↓reduceIte, List.length_cons]
          exact Nat.le_trans (xih (o + 1) n) (Nat.le_succ _)
  have hkeptLen := hcompLen blocks 0 0
  obtain ⟨es', hes', _, hmem⟩ := mapM_reindex_of_all (fun e he =>
    let ⟨ni, hlook, _⟩ := hall e he; ⟨ni, hlook⟩)
  refine ⟨es', by simpa [compactBlockPool] using hes', by simpa [compactBlockPool] using hkeptLen, ?_⟩
  intro e' he'
  obtain ⟨orig, horig, ni, hni, rfl⟩ := hmem e' he'
  obtain ⟨nj, hnj, hltNew, blk, hgetOrig, hgetNew⟩ := hall orig horig
  have hninj : ni = nj := by
    rw [hni] at hnj
    simpa using hnj
  subst hninj
  have hOrigIdxBound : ni < blocks.length := by omega
  have hltU32 : ni < UInt32.size := by omega
  have htoNat : (UInt32.ofNat ni).toNat = ni := u32_ofNat_toNat hltU32
  refine ⟨blk, by simpa [compactBlockPool, htoNat] using hgetNew, ?_, orig, horig, rfl, rfl, rfl, rfl, hgetOrig⟩
  rw [htoNat, List.getElem?_eq_getElem hOrigIdxBound]
  simp

/-! ### Chunk-Local ISA Filter Reassembly Parity (`Microfat.ElfFilter` Bridge) -/

theorem v3_chunk_local_x86_reassembly (es : List Microfat.ElfFilter.FilteredExtent) :
    Microfat.ElfFilter.reassembleExtents
        ((es.map (Microfat.ElfFilter.applyExtentX86 true)).map (Microfat.ElfFilter.applyExtentX86 false)) =
      Microfat.ElfFilter.reassembleExtents es :=
  Microfat.ElfFilter.x86_chunk_local_reassembly es

theorem v3_chunk_local_arm64_reassembly (es : List Microfat.ElfFilter.FilteredExtent) :
    Microfat.ElfFilter.reassembleExtents
        ((es.map (Microfat.ElfFilter.applyExtentArm64 true)).map (Microfat.ElfFilter.applyExtentArm64 false)) =
      Microfat.ElfFilter.reassembleExtents es :=
  Microfat.ElfFilter.arm64_chunk_local_reassembly es

end Microfat.FormatV3
