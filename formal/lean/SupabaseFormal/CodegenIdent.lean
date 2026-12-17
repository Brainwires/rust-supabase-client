namespace SupabaseFormal.CodegenIdent

/-!
# Codegen Rust Identifier Sanitization & Keyword Escaping (`supabase-client-codegen`)

Formal specification and proofs for `crates/supabase-client-codegen/src/ident.rs`:
- Exact Rust strict and reserved keyword sets (through Rust 2024).
- Non-raw-escapable keyword handling (`self`, `Self`, `super`, `crate` -> `<kw>_`).
- Raw-identifier escaping (`r#<kw>`) for all other Rust keywords.
- `sanitizeSnake` and `sanitizePascal` totality, non-emptiness, and keyword avoidance.
-/

/-- Strict and reserved Rust keywords through Rust 2024. -/
def rustKeywords : List String :=
  [ "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else",
    "enum", "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop",
    "match", "mod", "move", "mut", "pub", "ref", "return", "self", "Self",
    "static", "struct", "super", "trait", "true", "type", "unsafe", "use",
    "where", "while", "abstract", "become", "box", "do", "final", "macro",
    "override", "priv", "try", "typeof", "unsized", "virtual", "yield", "gen" ]

/-- Keywords that Rust forbids even in `r#...` raw-identifier form. -/
def nonRawKeywords : List String :=
  [ "self", "Self", "super", "crate" ]

def isRustKeyword (s : String) : Bool :=
  rustKeywords.contains s

def isNonRawKeyword (s : String) : Bool :=
  nonRawKeywords.contains s

/-- Escape an identifier candidate if it collides with a Rust keyword. -/
def escapeRustIdent (ident : String) : String :=
  if isNonRawKeyword ident then
    ident ++ "_"
  else if isRustKeyword ident then
    "r#" ++ ident
  else
    ident

private def isAsciiAlphaNum (c : Char) : Bool :=
  c.isAlpha && c.val < 128 || (c.isDigit && c.val < 128)

private def isAsciiUpper (c : Char) : Bool :=
  'A' ≤ c && c ≤ 'Z'

private def isAsciiLower (c : Char) : Bool :=
  'a' ≤ c && c ≤ 'z'

private def isAsciiDigit (c : Char) : Bool :=
  '0' ≤ c && c ≤ '9'

private def toAsciiLower (c : Char) : Char :=
  if isAsciiUpper c then Char.ofNat (c.val.toNat + 32) else c

private def toAsciiUpper (c : Char) : Char :=
  if isAsciiLower c then Char.ofNat (c.val.toNat - 32) else c

private def snakeLoop (chars : List Char) (prevSep : Bool) (prevLowerOrDigit : Bool)
    (acc : List Char) : List Char :=
  match chars with
  | [] => acc
  | ch :: rest =>
      if isAsciiAlphaNum ch then
        if isAsciiUpper ch then
          let acc' :=
            if prevLowerOrDigit && !acc.isEmpty && acc.getLast? != some '_' then
              acc ++ ['_', toAsciiLower ch]
            else
              acc ++ [toAsciiLower ch]
          snakeLoop rest false false acc'
        else
          snakeLoop rest false true (acc ++ [ch])
      else if !prevSep then
        snakeLoop rest true false (acc ++ ['_'])
      else
        snakeLoop rest prevSep prevLowerOrDigit acc

private def trimUnderscores (cs : List Char) : List Char :=
  let noLead := cs.dropWhile (· == '_')
  (noLead.reverse.dropWhile (· == '_')).reverse

/-- Canonical Rust `snake_case` identifier sanitizer. -/
def sanitizeSnake (raw : String) : String :=
  let trimmed := trimUnderscores (snakeLoop raw.toList true false [])
  match trimmed with
  | [] => "field"
  | c :: _ =>
      let withPrefix := if isAsciiDigit c then '_' :: trimmed else trimmed
      escapeRustIdent (String.mk withPrefix)

private def pascalLoop (chars : List Char) (startWord : Bool) (prevLower : Bool)
    (acc : List Char) : List Char :=
  match chars with
  | [] => acc
  | ch :: rest =>
      if isAsciiAlphaNum ch then
        if isAsciiUpper ch then
          let c' := if startWord || prevLower then ch else toAsciiLower ch
          pascalLoop rest false false (acc ++ [c'])
        else if isAsciiLower ch then
          let c' := if startWord then toAsciiUpper ch else ch
          pascalLoop rest false true (acc ++ [c'])
        else
          pascalLoop rest true false (acc ++ [ch])
      else
        pascalLoop rest true false acc

/-- Canonical Rust `PascalCase` type/variant identifier sanitizer. -/
def sanitizePascal (raw : String) : String :=
  let built := pascalLoop raw.toList true false []
  match built with
  | [] => "T"
  | c :: _ =>
      let prefixed := if isAsciiUpper c then built else 'T' :: built
      let s := String.mk prefixed
      if s == "Self" then "SelfType" else s

/-! ### Machine-Checked Theorems -/

/-- Every non-raw keyword is a Rust keyword. -/
theorem non_raw_subset_of_keywords :
    ∀ s ∈ nonRawKeywords, isRustKeyword s = true := by
  decide

/-- Non-raw keywords (`self`, `Self`, `super`, `crate`) always get a trailing `_`
    instead of an illegal `r#` prefix. -/
theorem non_raw_keyword_gets_underscore (s : String)
    (h : isNonRawKeyword s = true) :
    escapeRustIdent s = s ++ "_" := by
  simp [escapeRustIdent, h]

/-- Raw-escapable Rust keywords always get the `r#` raw-identifier prefix. -/
theorem raw_escapable_keyword_gets_r_hash (s : String)
    (hnr : isNonRawKeyword s = false)
    (hkw : isRustKeyword s = true) :
    escapeRustIdent s = "r#" ++ s := by
  simp [escapeRustIdent, hnr, hkw]

/-- Non-keywords pass through `escapeRustIdent` unchanged. -/
theorem non_keyword_unchanged (s : String)
    (hkw : isRustKeyword s = false) :
    escapeRustIdent s = s := by
  have hnr : isNonRawKeyword s = false := by
    cases h : isNonRawKeyword s
    · rfl
    · have hmem : s ∈ nonRawKeywords := by
        simpa [isNonRawKeyword] using h
      have htrue := non_raw_subset_of_keywords s hmem
      rw [htrue] at hkw
      cases hkw
  simp [escapeRustIdent, hnr, hkw]

private theorem no_keyword_ends_with_underscore :
    ∀ k ∈ rustKeywords, k.data.getLast? ≠ some '_' := by
  decide

private theorem no_keyword_starts_with_r_hash :
    ∀ k ∈ rustKeywords, k.data.take 2 ≠ ['r', '#'] := by
  decide

private theorem getLast?_append_single {α : Type} (xs : List α) (x : α) :
    (xs ++ [x]).getLast? = some x := by
  induction xs with
  | nil => rfl
  | cons a as ih =>
      cases as with
      | nil => rfl
      | cons b bs =>
          simpa using ih

/-- No output of `escapeRustIdent` is ever an unescaped Rust keyword. -/
theorem escapeRustIdent_never_keyword (s : String) :
    isRustKeyword (escapeRustIdent s) = false := by
  unfold escapeRustIdent
  by_cases hnr : isNonRawKeyword s = true
  · simp only [hnr, ↓reduceIte]
    cases h : isRustKeyword (s ++ "_")
    · rfl
    · have hmem : (s ++ "_") ∈ rustKeywords := by
        simpa [isRustKeyword] using h
      have hne := no_keyword_ends_with_underscore (s ++ "_") hmem
      have hlast : (s ++ "_").data.getLast? = some '_' := by
        change (s.data ++ ['_']).getLast? = some '_'
        exact getLast?_append_single s.data '_'
      exact absurd hlast hne
  · simp only [hnr, ↓reduceIte]
    by_cases hkw : isRustKeyword s = true
    · simp only [hkw, ↓reduceIte]
      cases h : isRustKeyword ("r#" ++ s)
      · rfl
      · have hmem : ("r#" ++ s) ∈ rustKeywords := by
          simpa [isRustKeyword] using h
        have hne := no_keyword_starts_with_r_hash ("r#" ++ s) hmem
        have htake : ("r#" ++ s).data.take 2 = ['r', '#'] := by
          change (['r', '#'] ++ s.data).take 2 = ['r', '#']
          rfl
        exact absurd htake hne
    · simp only [hkw, ↓reduceIte]
      cases h : isRustKeyword s
      · simp [h]
      · exact absurd h hkw

private theorem escapeRustIdent_non_empty (s : String) (hne : s ≠ "") :
    escapeRustIdent s ≠ "" := by
  unfold escapeRustIdent
  by_cases hnr : isNonRawKeyword s = true
  · simp only [hnr, ↓reduceIte]
    intro heq
    have hdata := congrArg String.data heq
    have hnil : s.data ++ ['_'] = [] := hdata
    exact List.append_ne_nil_of_right_ne_nil s.data (by decide) hnil
  · simp only [hnr, ↓reduceIte]
    by_cases hkw : isRustKeyword s = true
    · simp only [hkw, ↓reduceIte]
      intro heq
      have hdata := congrArg String.data heq
      have hnil : ['r', '#'] ++ s.data = [] := hdata
      exact List.append_ne_nil_of_left_ne_nil (by decide) s.data hnil
    · simp only [hkw, ↓reduceIte]
      exact hne

/-- `sanitizeSnake` never returns an empty identifier. -/
theorem sanitizeSnake_non_empty (raw : String) :
    sanitizeSnake raw ≠ "" := by
  unfold sanitizeSnake
  cases h : trimUnderscores (snakeLoop raw.toList true false []) with
  | nil => decide
  | cons c cs =>
      simp only
      apply escapeRustIdent_non_empty
      by_cases hd : isAsciiDigit c = true
      · simp only [hd, ↓reduceIte]
        intro heq
        have hdata := congrArg String.data heq
        cases hdata
      · simp only [hd, ↓reduceIte]
        intro heq
        have hdata := congrArg String.data heq
        cases hdata

/-- `sanitizePascal` never returns an empty type name. -/
theorem sanitizePascal_non_empty (raw : String) :
    sanitizePascal raw ≠ "" := by
  unfold sanitizePascal
  cases h : pascalLoop raw.toList true false [] with
  | nil => decide
  | cons c cs =>
      simp only
      let prefixed := if isAsciiUpper c then c :: cs else 'T' :: c :: cs
      change (if (String.mk prefixed == "Self") = true then "SelfType" else String.mk prefixed) ≠ ""
      by_cases hs : (String.mk prefixed == "Self") = true
      · simp only [hs, ↓reduceIte]
        decide
      · simp only [hs, ↓reduceIte]
        intro heq
        have hdata := congrArg String.data heq
        have hpne : prefixed ≠ [] := by
          dsimp [prefixed]
          by_cases hu : isAsciiUpper c = true <;> simp [hu]
        exact hpne hdata

/-- `sanitizePascal` never produces the reserved Rust type name `"Self"`. -/
theorem sanitizePascal_never_self (raw : String) :
    sanitizePascal raw ≠ "Self" := by
  unfold sanitizePascal
  cases h : pascalLoop raw.toList true false [] with
  | nil => decide
  | cons c cs =>
      simp only
      let prefixed := if isAsciiUpper c then c :: cs else 'T' :: c :: cs
      change (if (String.mk prefixed == "Self") = true then "SelfType" else String.mk prefixed) ≠ "Self"
      by_cases hs : (String.mk prefixed == "Self") = true
      · simp only [hs, ↓reduceIte]
        decide
      · simp only [hs, ↓reduceIte]
        intro heq
        simp at heq
        have hbeq : (String.mk prefixed == "Self") = true := by
          rw [heq]
          rfl
        exact hs hbeq

end SupabaseFormal.CodegenIdent
