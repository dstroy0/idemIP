# What is proven, and what is not

This page has each thing that a certification laboratory asks for about the code and about the tools, the evidence that
CI makes for it, and what is open. It names the standard, and it does not say that anybody certified this library.

A lab decides with the text of its standard. DO-178C, DO-330, ISO 26262 and IEC 61508 are not free documents, so this
page has their objectives in its own words, from the published guides at the end.

## The tools

A tool that checks code can fail to find a defect, and then nobody sees it. So each gate must show that it finds what it
says that it finds.

| What a laboratory asks                                                                                  | Evidence                                                                                                                         | State |
| ------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- | ----- |
| The requirements of the tool are written (DO-330 Table T-0 objective 2, IEC 61508-3 sec 7.4.4)          | `python test/tools_test.py --list`                                                                                               | done  |
| The tool meets them, in the environment that uses it (T-0 objectives 3 and 5, ISO 26262-8 sec 11.4.9 a) | A defect for each requirement goes into a copy of this tree. The gate must fail and must name it. CI runs this for each push     | done  |
| The requirements are complete and right for the use (T-0 objectives 6 and 7)                            | Each function of a gate goes empty in turn, and a requirement must then fail. A gate that CI runs and that has no entry fails CI | done  |
| The reaction to input that is not normal (ISO 26262-8 sec 11.4.9 c)                                     | Each gate must fail for a tree in which it finds nothing to read                                                                 | done  |
| The known limits (DO-330 Table T-10, ISO 26262-8 sec 11.4.9 b)                                          | `python test/tools_test.py --list` has them for each gate                                                                        | done  |
| The same for the traceability tools and the runner of the NIST vectors                                  | [traceability.md](traceability.md)                                                                                               | done  |
| The same for the sanitizers, the coverage, the fuzzer, the runners, the warnings and each feature off   | `test/build_proof.py` puts a defect into the tree of each job, and the job must stop at it                                       | done  |
| Tools of other parties: CodeQL, SonarQube, GCC, Clang, CMake, Lean                                      | A corpus with known defects, and the version of each tool                                                                        | open  |

## The code

The rows are the objectives of DO-178C Tables A-5 to A-7 that the code can answer.

| Objective                                            | Evidence                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | State   |
| ---------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
| Test procedures and results are right (A-7 1 and 2)  | The fault check: a linked function goes empty, and a case must fail                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | done    |
| Each requirement has a test (A-7 3 and 4)            | [The traceability matrix](traceability.md). Its register has a reason for each clause with no code here, and no clause is open                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | done    |
| Statement and decision coverage (A-7 6 and 7)        | CI fails below 100 % of the lines and the branches of `src/` with no mark. The marked code is below                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | done    |
| Modified condition/decision coverage (A-7 5)         | CI fails where a condition of `src/` with no mark does not show its own effect. GCC 14 measures it, as masking MC/DC                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | done    |
| Control coupling (A-7 8)                             | Each suite links the whole library, and no suite replaces a unit. So the coverage of each line is also the coverage of each call between two units. `test/unwired_entries.py` has each entry with no caller                                                                                                                                                                                                                                                                                                                                                                                                                      | done    |
| Data coupling (A-7 8)                                | `harness.py coupling` puts three faults on each value that one unit gives to another in an operand block, or reads out of one, and a suite must fail for one of them. A run with no end shows nothing, because it looks the same as a long one. `tools/dev_env/coupling.txt` has the values that no suite shows, each with the reason. CI fails for a value that is not there and for one with no reason, and `test/build_proof.py coupling` plants a defect of each kind. `deadstate.py` has each field with no reader                                                                                                          | done    |
| Object code that has no source (A-7 9)               | `test/verify/verify.py` gives each instruction of each build to its function in `src/`, and fails for one that has none. It does so for GCC, the newest GCC and Clang, for 64 and for 32 bits, for Thumb-2, PowerPC and s390x, and for the image of an LTO link. The builds of each target also send the same octets for the same inputs. Each clause with code has machine code in each build, and the job keeps it. `tools/dev_env/objects.py` fails for a symbol that MMgr does not define. Each suite also runs on the machine code of Thumb-2, PowerPC and s390x in an emulator, and the last two have the high octet first | done    |
| The compiler (DO-330, ISO 26262-8 11)                | The builds of the compilers replay the same inputs and must do the same, and the code of Clang must be the one that its IR gives. A fault that each compiler has in the same way does not show                                                                                                                                                                                                                                                                                                                                                                                                                                   | done    |
| Robust against input that is not valid (A-6 2 and 4) | Cases for each operand that is not valid, the sanitizers, the vectors that a peer forged in Project Wycheproof, and the fuzzer on the receive path and on each parser of a whole message                                                                                                                                                                                                                                                                                                                                                                                                                                         | in work |
| Accurate: stack (A-5 6)                              | No function calls itself, and the deepest call has 3960 octets of stack: GCC, `-O2`, x86-64, with no driver and no interrupt. CI fails over 4096                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | done    |
| Accurate: time (A-5 6)                               | [Timing and worst-case execution time](wcet.md): a ceiling or a class for each loop, the symbolic bound of each entry, and the worst time that the tests saw. CI counts the turns of each loop against its ceiling, and measures each entry again. No target is measured, and no test makes each table full at the same time                                                                                                                                                                                                                                                                                                     | in work |
| Accurate: overflow (A-5 6)                           | The undefined behavior sanitizer, and the determinism builds. `src/crypto` has no divide instruction                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | done    |

### The constants of the transforms

ML-KEM and ML-DSA are right only where the modulus is prime and each twiddle constant is the right power of the right root.
[theory/twiddle_constants](../theory/twiddle_constants) proves both in Lean 4 for the numbers of the C, which it reads out of `ml_kem.c`
and `ml_dsa.c` at the build:

| What                                                                                   | Theorem                                   |
| -------------------------------------------------------------------------------------- | ----------------------------------------- |
| A witness proves that a modulus of the shape k * 2^n + 1 is prime (Proth)              | `proth`, `kem_prime`, `dsa_prime`         |
| Two exponentiations prove the order of a root                                          | `order_two_pow`, `kem_order`, `dsa_order` |
| Each entry of the C is the power that FIPS 203 and FIPS 204 give                       | `kem_table`, `dsa_table`                  |
| A table of half of the order obeys the same law, so the law does not show a wrong root | `half_order_obeys`                        |
| Only one table passes the check of the C                                               | `kem_check`, `dsa_check`                  |

CI puts four wrong numbers into the C, and the proof must stop at each one. The proof is of the source. With
`IDEMIP_ENABLE_TWIDDLE_CHECK`, the program makes the same check at each use, against a fault of the machine. Two suites have
the butterflies of the library and put faults into them: at one load, at each use of one constant, in each layer at the same time,
at each constant, and as the full table of a different root. The entry must then give no output. `test/build_proof.py twiddles` takes each part of the check out in turn, and a suite must fail each time.

### Timing

DO-178C sec 6.3.4 f asks for the worst-case execution timing. [wcet.md](wcet.md) has two answers, and this is what each one proves:

- **The bound in turns** comes from the source, and it holds for each target. `tools/dev_env/wcet.py --check` fails for a loop with
  no ceiling and for a function that calls itself. A person wrote the ceiling of each loop whose head does not have it, so each of those is a claim. The job `turns`
  puts a counter into each loop, and no loop goes over its ceiling in any suite or corpus. That is a test, and not a proof.
- **The time** is a measurement by the monotonic clock. The job `times` measures each entry again, and it fails for one that takes
  ten times its time in the table.

What is open: the time on a target, a run with each table full at the same time, and the loops of MMgr, which are in the time and not
in the turns.

### The code that no test reaches

Some code of `src/` is there for a state that the rest of the library does not let happen. A mark takes such a line out of
the coverage, so the 100 % above is of the code with no mark. DO-178C sec 6.4.4.3 asks for a reason for each one.
`tools/dev_env/marks.py` fails for a mark with no reason in a comment, and for a mark that hides nothing. CI prints how
much the marks hide. With them counted, the tests take 99.7 % of the lines and 99.0 % of the branches.

That each reason is true is not proven by a tool. It is a review, and nobody independent of the author did it.

## The minimum of NIST IR 8397

| Technique                               | Evidence                                                                                                                                                                                                                                    | State          |
| --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------- |
| Threat modeling                         | [threat-model.md](threat-model.md), with the case that shows each defense                                                                                                                                                                   | done           |
| Automated testing                       | CI for each push                                                                                                                                                                                                                            | done           |
| Static analysis                         | CodeQL, SonarQube, and the warnings as errors                                                                                                                                                                                               | done           |
| Review for secrets in the source        | `tools/dev_env/secrets_scan.py` reads each file in CI, and its proof plants a secret of each form. GitHub scans the history, and stops a push that has a token of a service                                                                 | done           |
| The integrity of the source             | `manifest.tsv` has the SHA-256 of each file. The hook of the commit signs it, and `tools/dev_env/manifest.py --check` fails in CI for a file, a line or a signature that is not right. `test/manifest_test.py` plants a defect of each kind | done           |
| Checks of the language and the compiler | The address and undefined behavior sanitizers, and the memory sanitizer for the time of the crypto                                                                                                                                          | done           |
| Black box cases                         | The cases of each clause                                                                                                                                                                                                                    | done           |
| Structural cases, 80 % or more          | 100 %                                                                                                                                                                                                                                       | done           |
| Cases for earlier defects               | A repair starts with a case that fails. No check proves it for each repair                                                                                                                                                                  | in work        |
| Fuzzing                                 | The receive path, DHCPv4, DHCPv6, the answers of DNS, and each call of the cryptography that takes a key, a signature or a ciphertext of a peer                                                                                             | done           |
| Web scanner                             | The library has no web service                                                                                                                                                                                                              | not applicable |
| Included code | The library needs MMgr alone, and `objects.py` proves it. `harness.py included` runs the suites of MMgr in CI at the commit that this tree has. It fails for a suite that fails, for a line of MMgr with no case, and below 99 % of the branches. The headers of embedded_types have the suites of their own repository. The sanitizers and the cases of this library run through both | done |

## The guides

- [DO-330: benefits of the new tool qualification document](https://www.adacore.com/uploads/books/do-330-ed-215-tool-qualification-document.pdf)
- [NASA/CR-2017-219371, Formal Methods Tool Qualification](https://shemesh.larc.nasa.gov/fm/FMinCert/NASA-CR-2017-219371.pdf)
- [The objectives of DO-178C, in a guide of AdaCore](https://learn.adacore.com/booklets/adacore-technologies-for-airborne-software/chapters/summary.html)
- [NIST IR 8397, Guidelines on Minimum Standards for Developer Verification of Software](https://nvlpubs.nist.gov/nistpubs/ir/2021/NIST.IR.8397.pdf)
- [ISO 26262 tool confidence levels, in a paper of Synopsys](https://www.synopsys.com/content/dam/synopsys/solutions/documents/automotive-tool-confidence-iso-26262-wp.pdf)
- [NPR 7150.2D SWE-136, software tool accreditation](https://swehb.nasa.gov/x/84PeB)
