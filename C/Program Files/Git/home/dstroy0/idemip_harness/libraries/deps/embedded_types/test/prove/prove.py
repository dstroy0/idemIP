# embedded_types - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
"""harness.py prove: the proof harnesses and the thread clients under test/prove, each under its provers.

Five arms hold them:

  cbmc       each harness named *_prove.c, a C program of inputs, assumptions and assertions (prove.h). Each one states
             theorems of theory/embedded_types on the C functions. CBMC unwinds it to the bound of its entry in
             CBMC_BOUNDS, with unwinding assertions, so a bound too small for a loop fails. It runs on each set of defines
             of the entry, one word width or target to each set. A second run with PROVE_REACH must fail: it asserts
             the end of the harness unreachable. A harness whose assumptions leave no path passes each assertion and
             proves nothing.
  genmc      each client named *_threads.c, two or three threads on the real headers, under each memory model in
             GENMC_MODELS. GenMC explores each execution that the model allows. It reports a failed assertion, a data
             race, or a thread asleep in a wait of thread_host.h that no later wake ends. A client that passes under
             one model and fails under another names the order that the code needs.
  match      match_values.c and MatchValues.lean on each row of MATCH_ROWS. GCC compiles the C on the row, and the
             program writes the constants of the headers and the results of the C functions, one per line. The first
             three lines are the inputs of the row. The Lean program takes those inputs and writes the same lines from
             the definitions of theory/embedded_types. A line that differs fails the row. So the run fails where a
             definition of Lean no longer gives the value of the C.
  litmus     each litmus test of PTX_LITMUS under the PTX model of ISA 7.5 in Dat3M. A test copies the sequence of
             loads, stores, read-modify-writes and fences of the device arm for one pattern of the turnstile. The
             model must forbid the outcome of a fenced test and allow the outcome of its weaker copy.
  mutate     each mutant of MUTANTS, a copy of include/ with one fence or one order of the C11 arm removed or
             weakened. GenMC runs the clients on it under MUTANT_MODELS, and one client must fail. A mutant that each
             client passes is a fence or an order that no client checks.

CBMC does not run the thread clients. Each call passes a Cfg compound literal that holds pointers, and the thread
model of CBMC takes each such literal as a shared pointer. CBMC then stops with
`pointer handling for concurrency is unsound`.

Each prover run has RUN_SECONDS of wall clock. At the limit, coreutils timeout stops the prover, and the run fails with
the limit named.

The provers run in WSL on a Windows host and directly on Linux. CBMC comes from the
distribution. GenMC comes from its source at ~/src/genmc, at the tag GENMC_TAG. The first run that needs it builds it
and installs it to ~/.local. Each run writes its logs to one folder under build/.
"""

import glob
import os
import shlex
import shutil
import subprocess
import time

# The wall clock of each prover run, in seconds
RUN_SECONDS = 900
# The exit status of coreutils timeout where it stopped the command
TIMED_OUT = 124
# The arms, in the order that a run takes them
ARMS = ["cbmc", "genmc", "match", "litmus", "mutate"]

# Each row of the match arm: the flags of GCC. The host row has the vector register of x86-64, the AVX2 row a wider
# one, and the x86 row has none, so it is an embedded target. Two rows set a narrower word on the host.
MATCH_ROWS = {
    "host": [],
    "avx2": ["-mavx2"],
    "x86": ["-m32"],
    "word32": ["-DEMBED_WORD_BITS=32", "-DMATCH_WORD_BITS_SET=32u"],
    "word16": ["-DEMBED_WORD_BITS=16", "-DMATCH_WORD_BITS_SET=16u"],
}
MATCH_FLAGS = "-std=c11 -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Werror"
MATCH_SOURCE = "test/prove/match_values.c"
MATCH_LEAN = "test/prove/MatchValues.lean"
# The Lean project that MatchValues.lean imports
LEAN_PROJECT = "theory/embedded_types"

# Each harness's bound: the loop unwind that CBMC holds it to, 0 for none, and the sets of defines that it runs on
CBMC_BOUNDS = {
    "atomic": {"unwind": 3, "defines": [[]]},
    "host_wait": {"unwind": 0, "defines": [[]]},
    "backoff": {"unwind": 0, "defines": [[], ["EMBED_WORD_BITS=32"], ["EMBED_WORD_BITS=16"],
                                        ["EMBED_TARGET=EMBED_TARGET_DEVICE"], ["EMBED_TARGET=EMBED_TARGET_EMBEDDED"]]},
    "lane_word": {"unwind": 5, "defines": [[], ["EMBED_WORD_BITS=32"]]},
    "stored_count": {"unwind": 0, "defines": [[], ["EMBED_TARGET=EMBED_TARGET_EMBEDDED"]]},
    "ticket_flags": {"unwind": 0, "defines": [[], ["EMBED_WORD_BITS=32"]]},
    "ticket_stamp": {"unwind": 0, "defines": [[], ["EMBED_WORD_BITS=32"]]},
}
CBMC = "cbmc"

# The models: sequential consistency, x86, C11, the hardware model under C11, and Armv8.
GENMC = "~/.local/bin/genmc"
GENMC_MODELS = ["--sc", "--tso", "--rc11", "--imm", "--arm8"]
# There is no unroll bound: each loop of a client ends by its finite passes and by the wakes of thread_host.h. The wait
# of thread_host.h is a loop that reads only the count of wakes. GenMC's spin-assume takes it as a wait, and
# --check-liveness reports an execution where no later wake ends it. A blocked execution is a branch where a read
# took a value that an assume refused, which GenMC drops; it is not a fault.
GENMC_FLAGS = ["--disable-estimation", "--check-liveness"]
# No --nthreads: the parallel exploration of GenMC corrupts its heap under the models that track dependencies, and it aborts.
GENMC_SOURCE = "https://github.com/MPI-SWS/genmc.git"
# The release that the clients use. Each host builds this tag. Thus, each host runs the same checker.
GENMC_TAG = "v0.20.0"
# The packages GenMC builds against, LLVM 20 among those its source supports
GENMC_PACKAGES = "cmake llvm-20-dev clang-20 libffi-dev zlib1g-dev libedit-dev bc g++-14 libzstd-dev libxml2-dev"
# The clang that GenMC runs at each check. It is a package, so a host with a GenMC build from a cache can lack it.
GENMC_CLANG = "/usr/lib/llvm-20/bin/clang"
INCLUDES = ["include", "test/prove", "test/support"]

# Each mutant: a name, the header under include/, and the edits, each a text and the text that replaces it. Each one
# removes or weakens one fence or one order of the C11 arm, which GenMC compiles. The mutant arm runs the clients on a
# copy of include/ with the edits, and one client must fail on it.
MUTANTS = [
    ("entry_fence", "embed_turnstile.h",
     [("            EMBED_ATOMIC_ORDERED();\n            return place;", "            return place;")]),
    ("growth_fence", "embed_turnstile.h",
     [("            EMBED_ATOMIC_ORDERED();\n            return grown_place;", "            return grown_place;")]),
    ("drain_fence", "embed_turnstile.h",
     [("    EMBED_ATOMIC_ORDERED();\n    const unsigned int open_lane_count =\n",
       "    const unsigned int open_lane_count =\n")]),
    ("drain_reads_first", "embed_turnstile.h",
     [("    EMBED_ATOMIC_ORDERED();\n    const unsigned int open_lane_count =\n"
       "        EMBED_CALL(embed_turnstile_open_lane_count, EmbedTurnstileOpenLaneCountCfg, args->set);\n",
       "    const unsigned int open_lane_count =\n"
       "        EMBED_CALL(embed_turnstile_open_lane_count, EmbedTurnstileOpenLaneCountCfg, args->set);\n"
       "    EMBED_ATOMIC_ORDERED();\n")]),
    ("fences_acq_rel", "embed_atomic.h",
     [("atomic_thread_fence(memory_order_seq_cst)", "atomic_thread_fence(memory_order_acq_rel)")]),
    ("load_relaxed", "embed_atomic.h",
     [("(&(word_)->value, memory_order_acquire)", "(&(word_)->value, memory_order_relaxed)")]),
    ("store_relaxed", "embed_atomic.h",
     [("(value_), memory_order_release)", "(value_), memory_order_relaxed)")]),
    ("exchange_relaxed", "embed_atomic.h",
     [("atomic_exchange_explicit(&(word_)->value, (value_), memory_order_acq_rel)",
       "atomic_exchange_explicit(&(word_)->value, (value_), memory_order_relaxed)")]),
    ("add_relaxed", "embed_atomic.h",
     [("atomic_fetch_add_explicit(&(word_)->value, (value_), memory_order_acq_rel)",
       "atomic_fetch_add_explicit(&(word_)->value, (value_), memory_order_relaxed)")]),
    ("or_relaxed", "embed_atomic.h",
     [("atomic_fetch_or_explicit(&(word_)->value, (value_), memory_order_acq_rel)",
       "atomic_fetch_or_explicit(&(word_)->value, (value_), memory_order_relaxed)")]),
    ("and_relaxed", "embed_atomic.h",
     [("atomic_fetch_and_explicit(&(word_)->value, (value_), memory_order_acq_rel)",
       "atomic_fetch_and_explicit(&(word_)->value, (value_), memory_order_relaxed)")]),
    ("swap_if_relaxed", "embed_atomic.h",
     [("(value_), memory_order_acq_rel, ", "(value_), memory_order_relaxed, "),
      ("memory_order_acquire))", "memory_order_relaxed))")]),
]
# Dat3M checks the litmus tests of test/prove/ptx under the PTX model of ISA 7.5. Each host builds this tag of its
# source in JVM mode, with the JDK and Maven of the distribution.
DAT3M_SOURCE = "https://github.com/hernanponcedeleon/Dat3M.git"
DAT3M_TAG = "4.5.0"
DAT3M_PACKAGES = "openjdk-25-jdk-headless maven"
DAT3M_JAVA = "/usr/lib/jvm/java-25-openjdk-amd64"
DAT3M_JAR = "~/src/dat3m/dartagnan/target/dartagnan.jar"
PTX_MODEL = "~/src/dat3m/cat/ptx-v7.5.cat"
# Each litmus test of test/prove/ptx, and whether the model must allow the outcome of its exists clause. A fenced
# test copies the sequence of the device arm, and the model must forbid its outcome. Its weaker copy must allow the
# outcome, so the fences are what forbid it.
PTX_LITMUS = {
    "entry_drain": False,
    "entry_drain_unfenced": True,
    "entry_drain_acq_rel": True,
    "leave_drain": False,
    "leave_drain_unfenced": True,
    "grow_drain": False,
    "grow_drain_unfenced": True,
    "lane_once": False,
}
# The model of the mutant arm: RC11, the model of C11 itself. An order that C11 needs shows there, on any hardware.
MUTANT_MODELS = ["--rc11"]
# The clients in the order that the mutant arm runs them, the fastest first. The first fault ends a mutant.
MUTANT_CLIENTS = ["atomic_order", "turnstile_resize", "turnstile_drain", "ticket_ring", "turnstile_resize_drain"]


def linux(root, command):
    """A shell command run on Linux: through WSL on a Windows host, directly on Linux."""
    if os.name == "nt":
        return subprocess.run(["wsl", "-e", "bash", "-lc", command], cwd=root, capture_output=True, text=True)
    return subprocess.run(["bash", "-lc", command], cwd=root, capture_output=True, text=True)


def linux_root(root, command):
    """A shell command run as root on Linux: through WSL's root user on a Windows host, through sudo on Linux."""
    if os.name == "nt":
        return subprocess.run(["wsl", "-u", "root", "-e", "bash", "-lc", command], cwd=root, capture_output=True,
                              text=True)
    return subprocess.run(["bash", "-lc", "sudo -n " + command], cwd=root, capture_output=True, text=True)


def bounded(root, command):
    """A prover command run as linux runs it, stopped at RUN_SECONDS. The result, whether the limit stopped it, and
    the seconds that it took."""
    started = time.monotonic()
    r = linux(root, "timeout --kill-after=30 %d %s" % (RUN_SECONDS, command))
    return r, r.returncode == TIMED_OUT, time.monotonic() - started


def genmc_ready(root):
    """None where GenMC runs, after its packages and its build where either is absent. The reason where a step failed."""
    built = linux(root, "test -x %s" % GENMC).returncode == 0
    if not built or linux(root, "test -x %s" % GENMC_CLANG).returncode != 0:
        print("  genmc     its packages install")
        r = linux_root(root, "env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq %s" % GENMC_PACKAGES)
        if r.returncode != 0:
            return "its packages did not install: " + (r.stdout + r.stderr).strip()[-200:]
    if built:
        return None
    print("  genmc     its build runs at ~/src/genmc, and installs to ~/.local")
    steps = [
        "mkdir -p ~/src",
        "test -d ~/src/genmc/.git || git clone --depth 1 --branch %s %s ~/src/genmc" % (GENMC_TAG, GENMC_SOURCE),
        "cd ~/src/genmc && CC=gcc-14 CXX=g++-14 cmake -DCMAKE_BUILD_TYPE=RelWithDebInfo "
        "-DCMAKE_PREFIX_PATH=/usr/lib/llvm-20 -DCMAKE_INSTALL_PREFIX=$HOME/.local -B RelWithDebInfo -S .",
        "cd ~/src/genmc && cmake --build RelWithDebInfo -j 8 && cmake --install RelWithDebInfo",
    ]
    for step in steps:
        r = linux(root, step)
        # GenMC's configure names the LLVM it found, and a build that fails needs that version to read
        for line in (r.stdout + r.stderr).splitlines():
            if "Using LLVM" in line:
                print("  genmc     " + line.strip().lstrip("-").strip())
        if r.returncode != 0:
            # The compiler's own error lines name the cause. The last lines are only make's summary of them.
            text = r.stdout + r.stderr
            errors = [line.strip() for line in text.splitlines() if "error:" in line][:5]
            return "its build stopped at `%s`: %s" % (step.split("&&")[-1].strip(),
                                                     " | ".join(errors) if errors else text.strip()[-600:])
    return None


def cbmc_ready(root):
    """None where CBMC runs, and the reason where it does not."""
    if linux(root, "command -v %s" % CBMC).returncode == 0:
        return None
    return "no cbmc on the path: the distribution package cbmc gives it"


def cbmc(root, source, unwind, defines, reach):
    """One run of CBMC on source: whether it reported success, the properties that failed, its text, and its
    seconds."""
    flags = ["-D " + d for d in defines] + ["-I " + i for i in INCLUDES]
    if unwind:
        flags += ["--unwind %d" % unwind, "--unwinding-assertions"]
    if reach:
        flags.append("-D PROVE_REACH")
    r, stopped, seconds = bounded(root, "%s %s %s" % (CBMC, " ".join(flags), shlex.quote(source)))
    text = r.stdout + r.stderr
    failed = [line.strip() for line in text.splitlines() if line.rstrip().endswith("FAILURE")]
    if stopped:
        failed.append("timed out after %d s" % RUN_SECONDS)
    return "VERIFICATION SUCCESSFUL" in text and not stopped, failed, text, seconds


def log_name(run_root, name, arm, label):
    """The path of the log of one run."""
    return os.path.join(run_root, "%s_%s_%s.txt" % (name, arm, label.replace("=", "_") or "default"))


def prove_harness(root, run_root, path, failures):
    """One harness under CBMC on each set of defines of its bound, each with its reach run."""
    name = os.path.basename(path)[:-len("_prove.c")]
    bound = CBMC_BOUNDS.get(name)
    if bound is None:
        failures.append("%s: no bound in CBMC_BOUNDS of test/prove/prove.py" % name)
        return
    source = os.path.relpath(path, root).replace("\\", "/")
    print("== %s" % name, flush=True)
    for defines in bound["defines"]:
        label = " ".join(defines)
        held, failed, text, seconds = cbmc(root, source, bound["unwind"], defines, reach=False)
        reached, _, _, reach_seconds = cbmc(root, source, bound["unwind"], defines, reach=True)
        with open(log_name(run_root, name, "cbmc", label), "w", encoding="utf-8") as log:
            log.write(text)
        print("  cbmc  %-36s %s (%.0f s, the reach run %.0f s)%s" % (
            label or "the default", "proved" if held else "FAILED", seconds, reach_seconds,
            "" if not reached else "  (VACUOUS: the end is unreachable)"), flush=True)
        for line in failed[:6]:
            print("      " + line)
        if not held:
            failures.append("%s cbmc %s: %s" % (name, label, "; ".join(failed[:3]) or "not proved"))
        if reached:
            failures.append("%s cbmc %s: the end of the harness is unreachable" % (name, label))


def genmc_text(root, client, model, includes):
    """One run of GenMC on client under model with the include folders given: its result, whether the limit stopped
    it, its text, and its seconds."""
    flags = GENMC_FLAGS + ["--"] + ["-I " + i for i in includes]
    r, stopped, seconds = bounded(root, "%s %s %s %s" % (GENMC, model, " ".join(flags), shlex.quote(client)))
    return r, stopped, r.stdout + r.stderr, seconds


def genmc(root, client, model, run_root, name):
    """One client under one memory model: proved with its count of executions, or the first fault GenMC names."""
    r, stopped, text, seconds = genmc_text(root, client, model, INCLUDES)
    with open(log_name(run_root, name, "genmc", model.lstrip("-")), "w", encoding="utf-8") as log:
        log.write(text)
    if stopped:
        return "FAILED: timed out after %d s" % RUN_SECONDS
    explored = [line for line in text.splitlines() if line.startswith("Number of complete executions explored")]
    if "No errors were detected" in text and r.returncode == 0:
        return "proved, %s executions (%.0f s)" % (explored[-1].split(":")[-1].strip() if explored else "?", seconds)
    faults = [line.strip() for line in text.splitlines()
              if line.startswith(("Error", "Assertion violation", "INTERNAL", "LLVM ERROR"))]
    return "FAILED: " + (faults[0] if faults else text.strip()[-200:])


def mutant(root, run_root, name, header, edits, clients, models):
    """One mutant: a copy of include/ with the edits, under each client and model until one fails. The client and
    the fault that killed it, or None where no client failed. A reason in place of a result where the mutant did not
    build or a run did not end."""
    folder = os.path.join(run_root, "mutants", name)
    shutil.copytree(os.path.join(root, "include"), os.path.join(folder, "include"))
    path = os.path.join(folder, "include", header)
    with open(path, encoding="utf-8", newline="") as source:
        text = source.read()
    for old, new in edits:
        if text.count(old) != 1:
            return None, "the edit `%s` is in include/%s %d times, not once" % (old.strip()[:60], header,
                                                                                 text.count(old))
        text = text.replace(old, new)
    with open(path, "w", encoding="utf-8", newline="") as source:
        source.write(text)
    includes = [os.path.relpath(os.path.join(folder, "include"), root).replace("\\", "/")] + INCLUDES[1:]
    for client in clients:
        client_name = os.path.basename(client)[:-len("_threads.c")]
        for model in models:
            r, stopped, out, seconds = genmc_text(root, client, model, includes)
            with open(os.path.join(folder, "%s_%s.txt" % (client_name, model.lstrip("-"))), "w",
                      encoding="utf-8") as log:
                log.write(out)
            if stopped:
                return None, "%s %s timed out after %d s" % (client_name, model.lstrip("-"), RUN_SECONDS)
            if "No errors were detected" in out and r.returncode == 0:
                continue
            # GenMC names a fault on a line of its own, then states that the verification did not succeed.
            faults = [line.strip() for line in out.splitlines()
                      if line.startswith(("Error", "Non-terminating", "Assertion violation"))]
            if not faults or "Verification unsuccesful" not in out:
                return None, "%s %s stopped with no fault: %s" % (client_name, model.lstrip("-"), out.strip()[-200:])
            return "%s %s: %s (%.0f s)" % (client_name, model.lstrip("-"), faults[0], seconds), None
    return None, None


def mutants(root, run_root, clients, models, failures):
    """Each mutant of MUTANTS: one client must fail on it."""
    order = {name: place for place, name in enumerate(MUTANT_CLIENTS)}
    clients = sorted(clients, key=lambda c: order.get(os.path.basename(c)[:-len("_threads.c")], len(order)))
    clients = [os.path.relpath(c, root).replace("\\", "/") for c in clients]
    for name, header, edits in MUTANTS:
        killed, reason = mutant(root, run_root, name, header, edits, clients, models)
        if reason:
            print("  mutant %-18s FAILED: %s" % (name, reason), flush=True)
            failures.append("mutant %s: %s" % (name, reason))
        elif killed is None:
            print("  mutant %-18s SURVIVED: each client passed" % name, flush=True)
            failures.append("mutant %s: each client passed on it" % name)
        else:
            print("  mutant %-18s killed by %s" % (name, killed), flush=True)


def dat3m_ready(root):
    """None where Dat3M runs, after its packages install and its build, and the reason where it does not."""
    if linux(root, "test -f %s && test -x %s/bin/java" % (DAT3M_JAR, DAT3M_JAVA)).returncode == 0:
        return None
    print("  litmus    the packages of Dat3M install")
    r = linux_root(root, "env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq %s" % DAT3M_PACKAGES)
    if r.returncode != 0:
        return "its packages did not install: " + (r.stdout + r.stderr).strip()[-300:]
    print("  litmus    its build runs at ~/src/dat3m")
    for step in (
        "test -d ~/src/dat3m/.git || git clone --depth 1 --branch %s %s ~/src/dat3m" % (DAT3M_TAG, DAT3M_SOURCE),
        "cd ~/src/dat3m && JAVA_HOME=%s mvn -q clean install -DskipTests" % DAT3M_JAVA,
    ):
        r = linux(root, step)
        if r.returncode != 0:
            stopped_at = step.split("&&")[-1].strip()
            return "its build stopped at `%s`: %s" % (stopped_at, (r.stdout + r.stderr).strip()[-600:])
    return None


def litmus(root, run_root, names, failures):
    """Each litmus test of PTX_LITMUS under the PTX model: the model allows the outcome of its exists clause where
    PTX_LITMUS says so, and forbids it elsewhere."""
    print("== litmus", flush=True)
    for name, allowed in PTX_LITMUS.items():
        if names and name not in names:
            continue
        test = "test/prove/ptx/%s.litmus" % name
        r, stopped, seconds = bounded(root, "env LD_LIBRARY_PATH=$HOME/src/dat3m/dartagnan/target/libs "
                                            "DAT3M_HOME=$HOME/src/dat3m DAT3M_OUTPUT=build/dat3m-output "
                                            "%s/bin/java -jar %s %s --target=ptx %s" %
                                      (DAT3M_JAVA, DAT3M_JAR, PTX_MODEL, test))
        text = r.stdout + r.stderr
        with open(log_name(run_root, name, "litmus", "ptx"), "w", encoding="utf-8") as log:
            log.write(text)
        # For an exists clause, Dat3M answers PASS where an execution of the model reaches the outcome. It answers
        # FAIL, with a violation of the program specification, where no execution reaches it.
        results = [line.split(":", 1)[1].strip() for line in text.splitlines() if line.startswith("Result:")]
        unreached = "Program specification violation found" in text
        if stopped or results not in (["PASS"], ["FAIL"]) or (results == ["FAIL"]) != unreached:
            reason = "timed out after %d s" % RUN_SECONDS if stopped else "no verdict: " + text.strip()[-300:]
            print("  litmus %-22s FAILED: %s" % (name, reason), flush=True)
            failures.append("litmus %s: %s" % (name, reason))
            continue
        found = results == ["PASS"]
        word = "allowed" if found else "forbidden"
        if found == allowed:
            print("  litmus %-22s %s, as it must be (%.0f s)" % (name, word, seconds), flush=True)
        else:
            print("  litmus %-22s FAILED: %s, and it must be %s" % (name, word, "allowed" if allowed else "forbidden"),
                  flush=True)
            failures.append("litmus %s: the model %s its outcome" % (name, "allows" if found else "forbids"))


def lake():
    """The path of lake: on the path, else in the folder of elan. None where neither has it."""
    found = shutil.which("lake")
    if found:
        return found
    elan = os.path.join(os.path.expanduser("~"), ".elan", "bin", "lake.exe" if os.name == "nt" else "lake")
    return elan if os.path.isfile(elan) else None


def match_row(root, run_root, row, flags, lake_path):
    """One row of the match arm: None where each line of the C and of Lean matches, else the reason."""
    program = "build/prove-match-%s" % row
    r = linux(root, "gcc %s %s -I include -o %s %s" % (MATCH_FLAGS, " ".join(flags), program, MATCH_SOURCE))
    if r.returncode != 0:
        return "the C did not build: " + (r.stdout + r.stderr).strip()[-300:]
    r = linux(root, "./" + program)
    if r.returncode != 0:
        return "the C program stopped with %d" % r.returncode
    c_lines = r.stdout.splitlines()
    inputs = [line.split()[-1] for line in c_lines[:3]]
    run = subprocess.run([lake_path, "env", "lean", "--run", os.path.join(root, MATCH_LEAN)] +
                         [str(int(value, 16)) for value in inputs], cwd=os.path.join(root, LEAN_PROJECT),
                         capture_output=True, text=True)
    if run.returncode != 0:
        return "the Lean program stopped: " + (run.stdout + run.stderr).strip()[-300:]
    lean_lines = run.stdout.splitlines()
    for side, lines in (("c", c_lines), ("lean", lean_lines)):
        with open(os.path.join(run_root, "match_%s_%s.txt" % (row, side)), "w", encoding="utf-8") as log:
            log.write("\n".join(lines) + "\n")
    for number, (c_line, lean_line) in enumerate(zip(c_lines, lean_lines), 1):
        if c_line != lean_line:
            return "line %d: the C has `%s`, Lean has `%s`" % (number, c_line, lean_line)
    if len(c_lines) != len(lean_lines):
        return "the C has %d lines, Lean has %d" % (len(c_lines), len(lean_lines))
    print("  match %-8s %d lines match" % (row, len(c_lines)), flush=True)
    return None


def match(root, run_root, failures):
    """Each row of MATCH_ROWS, after lake builds the Lean project."""
    lake_path = lake()
    if lake_path is None:
        failures.append("match: no lake on the path or in ~/.elan/bin")
        return
    print("== match", flush=True)
    built = subprocess.run([lake_path, "build"], cwd=os.path.join(root, LEAN_PROJECT), capture_output=True, text=True)
    if built.returncode != 0:
        failures.append("match: lake build failed: " + (built.stdout + built.stderr).strip()[-300:])
        return
    for row, flags in MATCH_ROWS.items():
        reason = match_row(root, run_root, row, flags, lake_path)
        if reason:
            print("  match %-8s FAILED: %s" % (row, reason), flush=True)
            failures.append("match %s: %s" % (row, reason))


def prove(root, run_root, names, wanted_models=None, wanted_arms=None):
    """Each harness and client, or those named, under each arm, or the arms named, and GenMC under each model, or the
    models named. 0 where each one proved, 1 where any did not."""
    os.makedirs(run_root, exist_ok=True)
    failures = ["no model named %s" % w for w in (wanted_models or []) if "--" + w not in GENMC_MODELS]
    failures += ["no arm named %s" % w for w in (wanted_arms or []) if w not in ARMS]
    arms = [a for a in ARMS if not wanted_arms or a in wanted_arms]
    models = [m for m in GENMC_MODELS if not wanted_models or m.lstrip("-") in wanted_models]
    harnesses = sorted(glob.glob(os.path.join(root, "test", "prove", "*_prove.c")))
    harnesses = [h for h in harnesses if not names or os.path.basename(h)[:-len("_prove.c")] in names]
    clients = sorted(glob.glob(os.path.join(root, "test", "prove", "*_threads.c")))
    clients = [c for c in clients if not names or os.path.basename(c)[:-len("_threads.c")] in names]
    if failures:
        arms = []
    if "cbmc" in arms and harnesses:
        reason = cbmc_ready(root)
        if reason:
            failures.append("cbmc: " + reason)
            arms.remove("cbmc")
    if ("genmc" in arms or "mutate" in arms) and clients:
        reason = genmc_ready(root)
        if reason:
            failures.append("genmc: " + reason)
            arms = [a for a in arms if a not in ("genmc", "mutate")]
    if "cbmc" in arms:
        for path in harnesses:
            prove_harness(root, run_root, path, failures)
    for path in clients if "genmc" in arms else []:
        name = os.path.basename(path)[:-len("_threads.c")]
        client = os.path.relpath(path, root).replace("\\", "/")
        print("== %s" % name, flush=True)
        for model in models:
            answer = genmc(root, client, model, run_root, name)
            print("  genmc %-6s %s" % (model.lstrip("-"), answer), flush=True)
            if not answer.startswith("proved"):
                failures.append("%s genmc %s: %s" % (name, model.lstrip("-"), answer))
    if "match" in arms and not names:
        match(root, run_root, failures)
    if "litmus" in arms:
        reason = dat3m_ready(root)
        if reason:
            failures.append("litmus: " + reason)
        else:
            litmus(root, run_root, names, failures)
    if "mutate" in arms and clients:
        print("== mutants", flush=True)
        mutants(root, run_root, clients, [m for m in MUTANT_MODELS if not wanted_models or m in models] or models,
                failures)
    print("prove: run in %s" % run_root)
    if failures:
        print("%d failures:" % len(failures))
        for failure in failures:
            print("  " + failure)
        return 1
    return 0
