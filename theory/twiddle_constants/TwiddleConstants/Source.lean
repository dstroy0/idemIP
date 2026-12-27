import Lean

/-!
# TwiddleConstants, the numbers of the C

`c_table% "file" "NAME"` is the array `NAME` of a C file as a `List Nat`, and `c_define% "file" "NAME"` is the number that
a `#define` gives. Lean reads the file at the build. Thus the theorems are about the numbers that the compiler gets, and a
change of one of them breaks the proof.

The paths are from the root of the repository.
-/

namespace TwiddleConstants

open Lean Elab Term Meta

/-- The text of a file of the repository, four directories above this one. -/
def sourceOf (path : String) : TermElabM String := do
  let here ← IO.FS.realPath (System.FilePath.mk (← getFileName))
  let some root := here.parent >>= (·.parent) >>= (·.parent) >>= (·.parent)
    | throwError "no repository above {here}"
  IO.FS.readFile (root / path)

/-- The numbers of a text that has them with the suffix of an unsigned literal. -/
def numbersOf (text : String) : List Nat :=
  (text.splitOn ",").filterMap fun one => (one.trimAscii.toString.dropEndWhile (fun c => c == 'u' || c == 'U')).toString.toNat?

elab "c_table% " path:str name:str : term => do
  let text ← sourceOf path.getString
  let [_, rest] := text.splitOn (name.getString ++ "[")
      |>.map (fun s => s) |> fun parts => match parts with
        | first :: second :: _ => [first, second]
        | other => other
    | throwError "{path.getString} has no array {name.getString}"
  let some body := (rest.splitOn "{")[1]? >>= fun s => (s.splitOn "}")[0]?
    | throwError "the array {name.getString} has no initializer"
  let entries := (body.splitOn ",").filter (fun one => !one.trimAscii.isEmpty)
  let numbers := numbersOf body
  -- An entry that is not a number must not go away without a word.
  if numbers.length != entries.length then
    throwError "the array {name.getString} has an entry that is not a number"
  return toExpr numbers

elab "c_define% " path:str name:str : term => do
  let text ← sourceOf path.getString
  for line in text.splitOn "\n" do
    match line.splitOn " " |>.filter (!·.isEmpty) with
    | "#define" :: key :: value :: _ =>
      if key == name.getString then
        match numbersOf value with
        | [n] => return toExpr n
        | _ => throwError "{name.getString} is not a number"
    | _ => pure ()
  throwError "{path.getString} does not define {name.getString}"

end TwiddleConstants
