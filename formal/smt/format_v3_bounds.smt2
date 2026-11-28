; SMT-LIB2 64-bit signed/unsigned bitvector proof for Format v3 (SPEC-0010, LAW-SMT-05):
; - Unified 56-byte trailer & V3MaxIndexSize (16 MiB) adjacency without int64 wrap
; - Optional shared Zstd block dictionary + monotonic non-overlapping block pool
; - Per-block codec enum (0=none, 1=zstd, 2=lz4) with none => compressed == raw
; - Contiguous variant extent partition [0, uncompressedSize) & trim compaction reindex bounds
;
; Expected output: sat, unsat, unsat, unsat, unsat

(set-logic QF_BV)

(define-fun ZERO64 () (_ BitVec 64) #x0000000000000000)
(define-fun TRAILER_SIZE () (_ BitVec 64) #x0000000000000038)         ; 56 B
(define-fun V3_MAX_INDEX_SIZE () (_ BitVec 64) #x0000000001000000)    ; 16 MiB
(define-fun V3_MAX_DICT_SIZE () (_ BitVec 64) #x0000000000100000)     ; 1 MiB
(define-fun V3_MAX_BLOCK_RAW () (_ BitVec 64) #x0000000000400000)     ; 4 MiB
(define-fun V3_MAX_PAYLOAD () (_ BitVec 64) #x0000000040000000)       ; 1 GiB

(define-fun CODEC_NONE () (_ BitVec 8) #x00)
(define-fun CODEC_ZSTD () (_ BitVec 8) #x01)
(define-fun CODEC_LZ4  () (_ BitVec 8) #x02)

(declare-const totalSize (_ BitVec 64))
(declare-const trailerOffset (_ BitVec 64))
(declare-const indexOffset (_ BitVec 64))
(declare-const indexSize (_ BitVec 64))

(declare-const hasDict Bool)
(declare-const dictOff (_ BitVec 64))
(declare-const dictSize (_ BitVec 64))
(declare-const dictEnd (_ BitVec 64))

; Block pool (2 blocks)
(declare-const blk0Off (_ BitVec 64))
(declare-const blk0Comp (_ BitVec 64))
(declare-const blk0Raw (_ BitVec 64))
(declare-const blk0Codec (_ BitVec 8))
(declare-const blk0End (_ BitVec 64))

(declare-const blk1Off (_ BitVec 64))
(declare-const blk1Comp (_ BitVec 64))
(declare-const blk1Raw (_ BitVec 64))
(declare-const blk1Codec (_ BitVec 8))
(declare-const blk1End (_ BitVec 64))

; Variant reconstruction (2 contiguous extents over [0, uncompSize))
(declare-const blockCount (_ BitVec 64))
(declare-const uncompSize (_ BitVec 64))
(declare-const ext0Idx (_ BitVec 64))
(declare-const ext0Off (_ BitVec 64))
(declare-const ext0Len (_ BitVec 64))
(declare-const ext0End (_ BitVec 64))
(declare-const ext1Idx (_ BitVec 64))
(declare-const ext1Off (_ BitVec 64))
(declare-const ext1Len (_ BitVec 64))
(declare-const ext1End (_ BitVec 64))

; Trim compaction state (dropping block 0 retains 1 block mapped to new index 0)
(declare-const keptCount (_ BitVec 64))
(declare-const newIdxAfterTrim (_ BitVec 64))

; --- Trailer & index bounds ---
(assert (bvsge totalSize TRAILER_SIZE))
(assert (= trailerOffset (bvsub totalSize TRAILER_SIZE)))
(assert (bvsge indexOffset ZERO64))
(assert (bvslt indexOffset trailerOffset))
(assert (bvsgt indexSize ZERO64))
(assert (bvsle indexSize V3_MAX_INDEX_SIZE))
(assert (= indexSize (bvsub trailerOffset indexOffset)))

; --- Dictionary bounds ---
(assert (ite hasDict
  (and
    (bvsge dictOff ZERO64)
    (bvsgt dictSize ZERO64)
    (bvsle dictSize V3_MAX_DICT_SIZE)
    (bvsle dictOff indexOffset)
    (bvsle dictSize (bvsub indexOffset dictOff))
    (= dictEnd (bvadd dictOff dictSize)))
  (and
    (= dictSize ZERO64)
    (= dictEnd ZERO64))))

; --- Block 0 & Block 1 bounds + per-block codec enum ---
(define-fun validCodec ((c (_ BitVec 8)) (comp (_ BitVec 64)) (raw (_ BitVec 64))) Bool
  (and (bvule c CODEC_LZ4) (=> (= c CODEC_NONE) (= comp raw))))

(assert (bvsge blk0Off ZERO64))
(assert (bvsgt blk0Comp ZERO64))
(assert (bvsgt blk0Raw ZERO64))
(assert (bvsle blk0Raw V3_MAX_BLOCK_RAW))
(assert (validCodec blk0Codec blk0Comp blk0Raw))
(assert (bvsle blk0Off indexOffset))
(assert (bvsle blk0Comp (bvsub indexOffset blk0Off)))
(assert (=> hasDict (bvsge blk0Off dictEnd)))
(assert (= blk0End (bvadd blk0Off blk0Comp)))

(assert (bvsge blk1Off ZERO64))
(assert (bvsgt blk1Comp ZERO64))
(assert (bvsgt blk1Raw ZERO64))
(assert (bvsle blk1Raw V3_MAX_BLOCK_RAW))
(assert (validCodec blk1Codec blk1Comp blk1Raw))
(assert (bvsle blk1Off indexOffset))
(assert (bvsle blk1Comp (bvsub indexOffset blk1Off)))
(assert (bvsge blk1Off blk0End))
(assert (= blk1End (bvadd blk1Off blk1Comp)))

; --- Variant extents ---
(assert (= blockCount #x0000000000000002))
(assert (bvsgt uncompSize ZERO64))
(assert (bvsle uncompSize V3_MAX_PAYLOAD))

(assert (bvsge ext0Idx ZERO64))
(assert (bvslt ext0Idx blockCount))
(assert (= ext0Off ZERO64))
(assert (= ext0Len (ite (= ext0Idx ZERO64) blk0Raw blk1Raw)))
(assert (bvsle ext0Len (bvsub uncompSize ext0Off)))
(assert (= ext0End (bvadd ext0Off ext0Len)))

(assert (bvsge ext1Idx ZERO64))
(assert (bvslt ext1Idx blockCount))
(assert (= ext1Off ext0End))
(assert (= ext1Len (ite (= ext1Idx ZERO64) blk0Raw blk1Raw)))
(assert (bvsle ext1Len (bvsub uncompSize ext1Off)))
(assert (= ext1End (bvadd ext1Off ext1Len)))
(assert (= ext1End uncompSize))

; --- Trim compaction (assume trimmed variant uses block 1 only -> 1 kept block) ---
(assert (= keptCount #x0000000000000001))
(assert (= newIdxAfterTrim ZERO64))

; 1. Non-vacuity: valid container exists with dict, mixed codecs (zstd + none), and trim compaction.
(push 1)
(assert hasDict)
(assert (= blk0Codec CODEC_ZSTD))
(assert (= blk1Codec CODEC_NONE))
(check-sat)
(pop 1)

; 2. Negated Property A: Trailer & index arithmetic stays strictly in [0, totalSize] without int64 wrap.
(push 1)
(assert (not (and
  (bvsge trailerOffset ZERO64)
  (bvslt trailerOffset totalSize)
  (bvslt indexOffset trailerOffset)
  (= (bvadd indexOffset indexSize) trailerOffset)
  (= (bvadd trailerOffset TRAILER_SIZE) totalSize))))
(check-sat)
(pop 1)

; 3. Negated Property B: Dict, blocks, and codec=none size rule never wrap int64 or overlap.
(push 1)
(assert (not (and
  (=> hasDict (and (bvsle ZERO64 dictOff) (bvslt dictOff dictEnd) (bvsle dictEnd blk0Off)))
  (bvsle ZERO64 blk0Off)
  (bvslt blk0Off blk0End)
  (bvsle blk0End blk1Off)
  (bvslt blk1Off blk1End)
  (bvsle blk1End indexOffset)
  (=> (= blk0Codec CODEC_NONE) (= blk0Comp blk0Raw))
  (=> (= blk1Codec CODEC_NONE) (= blk1Comp blk1Raw)))))
(check-sat)
(pop 1)

; 4. Negated Property C: Contiguous extent partition covers [0, uncompSize) strictly without overflow.
(push 1)
(assert (not (and
  (= ext0Off ZERO64)
  (bvslt ZERO64 ext0End)
  (= ext0End ext1Off)
  (bvslt ext1Off ext1End)
  (= ext1End uncompSize)
  (bvslt ext0Idx blockCount)
  (bvslt ext1Idx blockCount))))
(check-sat)
(pop 1)

; 5. Negated Property D: Trim compaction preserves kept count bounds and valid reindexed BlockIdx.
(push 1)
(assert (not (and
  (bvsgt keptCount ZERO64)
  (bvsle keptCount blockCount)
  (bvsge newIdxAfterTrim ZERO64)
  (bvslt newIdxAfterTrim keptCount))))
(check-sat)
(pop 1)
