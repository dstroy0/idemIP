# The traceability matrix

The matrix connects each normative clause of the RFCs and of the NIST documents to four things: the code that obeys it,
the test or the theorem that proves it, the branch coverage of that code, and a fault that the test finds. It also goes
back: each test case and each theorem names the clause that it is for, or stands in a list of the ones that do not.

CI builds the matrix from the tree for each commit, and fails where the tree and the matrix differ.

## A clause

A clause is one rule, and its name does not depend on the code.

| Name | What it is |
| --- | --- |
| `RFC9293-3.1-MUST-2` | The second MUST, SHALL or REQUIRED of section 3.1 of RFC 9293 |
| `RFC9293-3.7.4-SHOULD-1` | The first SHOULD or RECOMMENDED of section 3.7.4 |
| `FIPS180-4-5.3.3-SHALL-1` | The first "shall" of section 5.3.3 of FIPS 180-4 |
| `FIPS180-4-6.2.2-STEP-3` | Step 3 of the algorithm in section 6.2.2 |
| `FIPS203-7.1-ALG-19-STEP-1` | Line 1 of Algorithm 19, in section 7.1 of FIPS 203 |
| `FIPS197-5.1.2-DEF-1` | A section that states an operation with no step and no "shall" |

A sentence with two keywords has two clauses. An RFC with no keyword in capitals states its rules with "must" and "shall",
and those are its keywords. The texts are in `docs/learn/RFC` and `docs/learn/NIST`. A text before the table of contents
binds no code, so it has no clause.

## The four links

No person writes a link a second time. The comment that explains the code is the link.

```c
// FIPS 180-4 sec 5.3.3: "For SHA-256, the initial hash value, H(0), shall consist of the following eight 32-bit words".
static const embed_u32 sha256_h0[IDEMIP_SHA256_WORDS] = {
```

1. **Clause to code.** A comment links the function, macro or data object that it stands on or in. It quotes the words of
   the rule with the keyword in them, or gives the label of the RFC, such as MUST-16, or gives the number of a step, as in
   "FIPS 180-4 sec 6.2.2 steps 1 to 4" and "FIPS 203 sec 7.1 Algorithm 19 steps 1 to 3". The name of a document alone, of a
   section alone, or of an algorithm alone, links no rule and no step.
2. **Clause to evidence.** The same comment on a Unity case, on an operation of `test/acvp`, or on a theorem of `theory/`.
3. **Coverage.** `tracecover.py` runs each linked case alone. The case must enter a linked function, and the suites
   together must take each branch of each linked function.
4. **Fault.** `tracemutate.py` makes each linked function return at once, and runs the linked cases. At least one of them
   must fail. A case that enters a function and tests nothing of it does not pass this.

`tools/dev_env/rfc.py --audit` compares each quotation with the text of the document, so a link cannot quote words that the
document does not have.

## The decisions

`tools/dev_env/tracematrix.txt` holds what a person decided, and what is not complete.

| Part | Who writes it | What it has |
| --- | --- | --- |
| `[document]`, `[section]` | a person | What is out of scope, with the reason |
| `[caller]` | a person | A rule that the application must obey, with the entry that it uses |
| `[not-applicable]` | a person | A rule whose condition is always false here, with the reason |
| `[deviation]` | a person | A rule that the library does not obey, with the reason |
| `[proof]` | a person | A reason, the case that fails when it is false, and its positive control. For a thing that `src/` does not have, the case is a pattern that no name of `src/` matches, and the control is a name that it finds. The thing under another name does not show |
| `[text]` | a person | A reason that the words of the rule show, such as a rule for IANA |
| `[unproven]` | a person takes lines out | A reason that no case shows. No command adds one, so a new claim needs its proof |
| `[review]` | `--write`, `--review` | The hash of each linked function, and the hash of its evidence |
| `[open]` | `--write` | A clause with no code or no evidence |
| `[loose]` | `--write` | A test case or a theorem that names no clause |
| `[unreached]`, `[absent]` | `--write --cover` | A clause whose cases do not enter its code, and a linked function that no measured build has |
| `[insensitive]` | `tracemutate.py --write` | A clause whose cases find no fault |

A list says what is not proved yet. The gate fails when something new belongs in a list, and also when an entry of a list is
no longer true. So a list can get shorter with no warning lost, and it cannot get longer without a change that a reviewer
sees.

## When a function changes

`[review]` has two hashes for each linked function, and for each static helper that it calls. The first is of the signature
and the body, with no comment and no white space. The second is of the evidence. A helper has the evidence of its callers.

| What changed | What the gate does |
| --- | --- |
| Neither | It passes |
| A comment or the white space | It passes |
| The function and its evidence | It fails until `--write` records both |
| The function alone, its signature included | It fails, and `--write` does not accept it |

For the last one, change the test, or read the function against its clause and accept it by name:

```
python tools/dev_env/tracematrix.py --review src/tcp/tcp_isn.c:tcp_isn_derive
```

The new hash is then a line of the commit, where a reviewer sees it.

## The vectors of NIST

`test/acvp` runs the validation vectors that NIST publishes, on the crypto of `src/`. `manifest.txt` has the address and the
SHA-256 of each file: the JSON of the ACVP server, and the files of the CAVP where the server has none. A build with
`-DIDEMIP_ACVP=ON` gets the files, and a file with another digest stops it.

The vectors need `-DIDEMIP_CRYPTO_ALL=ON` too, because the manifest has files for each module.

`acvp_run.c` calls the crypto and knows no expected value. `acvp.py` has the expected values and calls no crypto. Each
message goes in complete, one octet at a time, and in parts of 67 octets, where the entry takes parts. A group that does not
run has a line in the manifest with the reason.

## The time of the cryptography

FIPS 197 sec 6.4 asks for protection against attacks on an implementation, and the time of a call is one of them.
`test_constant_time` marks each key and each message as secret and compares each result with a published value. A build with
Clang and `-DIDEMIP_CONSTANT_TIME=ON` uses MemorySanitizer, which stops at a branch or an address that a secret decides.

The proof has two limits. The sanitizer does not see an instruction whose time depends on its operands, such as a division.
It also reads the code of this one compiler, and another compiler can make a branch where this one makes none.

## The proof of the tools

A gate that never fails proves nothing, so each tool shows that it fails when it must.

| Tool | What it proves about itself |
| --- | --- |
| `tracematrix.py --prove` | On the tree itself, it changes each linked function, takes the code and the evidence from each clause, takes the clause from each case, and cites a section that no document has. The gate must name each fault |
| `acvp.py --prove` | It turns one bit in each octet of each expected value, and makes each wrong tag the right one. Each comparison must then fail |
| `test/constant_time/leak.c` | It leaks a secret by an address and by a branch. The sanitizer must report each one |
| `tracemutate.py` | Each file first goes through the same compile and link with no fault in it, and each case must pass. So a failure comes from the fault |
| `tracecover.py` | A run counts when Unity says that exactly one case ran, with no failure and none ignored. A linked function must be on the lines where gcov has it |
| `test/tracematrix_test.py`, `test/acvp_test.py` | Small trees and wrong engines, with the result that each must give |

## The commands

```
python tools/dev_env/tracematrix.py                        the totals of each document
python tools/dev_env/tracematrix.py --open 9293            the open clauses of one document, with their text
python tools/dev_env/tracematrix.py --check                the gate
python tools/dev_env/tracematrix.py --prove                the proof of the gate
python tools/dev_env/tracematrix.py --check --cover DIR    the gate, with the coverage build in DIR
python tools/dev_env/tracematrix.py --csv matrix.csv       the matrix, one line for each clause
python tools/dev_env/tracemutate.py DIR --check            the faults, with the build in DIR
python test/acvp/acvp.py --program DIR/test/acvp_run       the vectors of NIST
```

A feature can take the code of an older method out of the build: RACK replaces the loss recovery of RFC 6675, and CUBIC the
congestion avoidance of RFC 5681. So `--cover` and `tracemutate.py` take more than one build, and CI gives them two.

## What it does not prove

- A link says that the code and the test name the clause, and a fault says that the test depends on the code. A person must
  still judge that the test is sufficient for the words of the clause.
- A hash shows that a function changed, and that somebody accepted it. It does not show who, or that this person is
  independent of the author. The process of the project must give that.
- The coverage is of statements and branches. Level A of DO-178C asks for modified condition/decision coverage (MC/DC), and
  for qualified tools (DO-330).
- The vectors of NIST are the published samples. A certificate of the CAVP needs a session with an accredited laboratory.
