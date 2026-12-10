"""TLC harness for specs/ClientSession.tla: baseline, witnesses, and non-vacuity mutants."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

SPEC_DIR = Path(__file__).resolve().parent
SRC = (SPEC_DIR / "ClientSession.tla").read_text()
CFG = (SPEC_DIR / "ClientSession.cfg").read_text()

EXPECT = {
    "invariant": (12, "Invariant {} is violated."),
    "action": (13, "Action property {} is violated."),
}

DISTINCT_RE = re.compile(r"([\d,]+) distinct states found")


def header_only(config):
    cut = len(config)
    for marker in ("\nINVARIANT", "\nPROPERTY"):
        idx = config.find(marker)
        if idx != -1:
            cut = min(cut, idx)
    return config[:cut] + "\n"


def run_tlc(work_dir, name, module, cfg_text, expected=None, kind="invariant", exact_states=None):
    cfg_path = work_dir / f"{name}.cfg"
    cfg_path.write_text(cfg_text)
    meta = work_dir / f"meta_{name}"
    meta.mkdir(exist_ok=True)
    # Give every concurrent TLC JVM its own isolated java.io.tmpdir so parallel runs
    # never race while extracting standard TLA+ modules (Naturals.tla, FiniteSets.tla, TLC.tla).
    jvm_tmp = work_dir / f"tmp_{name}"
    jvm_tmp.mkdir(exist_ok=True)
    env = os.environ.copy()
    env["TMPDIR"] = str(jvm_tmp)
    existing_jto = env.get("JAVA_TOOL_OPTIONS", "").strip()
    tmp_flag = f"-Djava.io.tmpdir={jvm_tmp}"
    env["JAVA_TOOL_OPTIONS"] = f"{existing_jto} {tmp_flag}".strip() if existing_jto else tmp_flag

    workers = os.environ.get("TLC_WORKERS") or ("auto" if exact_states is not None else "2")
    cmd = ["tlc", "-deadlock", "-workers", workers, "-metadir", str(meta), "-config", str(cfg_path), str(work_dir / f"{module}.tla")]
    t0 = time.monotonic()
    res = subprocess.run(cmd, capture_output=True, text=True, cwd=str(work_dir), env=env)
    dt = time.monotonic() - t0
    out = res.stdout + "\n" + res.stderr

    if expected is None:
        if res.returncode != 0:
            raise AssertionError(f"{name} FAILED (rc={res.returncode}):\n{out[-2000:]}")
        matches = DISTINCT_RE.findall(out)
        if not matches:
            raise AssertionError(f"{name}: could not parse distinct state count")
        distinct = int(matches[-1].replace(",", ""))
        if exact_states is not None and distinct != exact_states:
            raise AssertionError(f"{name}: expected {exact_states} distinct states, got {distinct}")
        return f"PASS {name}: {distinct:,} distinct states ({dt:.1f}s)"

    exp_rc, exp_fmt = EXPECT[kind]
    exp_msg = exp_fmt.format(expected)
    if res.returncode != exp_rc or exp_msg not in out:
        raise AssertionError(
            f"{name} expected rc={exp_rc} and {exp_msg!r}, got rc={res.returncode}:\n{out[-1500:]}"
        )
    return f"KILLED {name} -> {expected} ({dt:.1f}s)"


def make_mutant(work_dir, name, edits, prop, kind="invariant"):
    changed = SRC.replace("MODULE ClientSession", f"MODULE {name}")
    for old, new in edits:
        if old == new or changed.count(old) != 1:
            raise ValueError(f"{name}: edit must match once (found {changed.count(old)} for {old!r})")
        changed = changed.replace(old, new)
    (work_dir / f"{name}.tla").write_text(changed)
    kw = "INVARIANT" if kind == "invariant" else "PROPERTY"
    cfg = header_only(CFG) + f"{kw} {prop}\n"
    return (name, name, cfg, prop, kind, None)


def main():
    skip_baseline = "--fast" in sys.argv
    with tempfile.TemporaryDirectory(prefix="tlc-client-session-") as td:
        work = Path(td)
        shutil.copy2(SPEC_DIR / "ClientSession.tla", work / "ClientSession.tla")
        shutil.copy2(SPEC_DIR / "ClientSession.cfg", work / "ClientSession.cfg")

        hdr = header_only(CFG)
        tasks = []

        # 1. Reachability witnesses (every key scenario must be reachable in the model)
        for witness in [
            "WitnessNeverStealDuringSync",
            "WitnessNeverHealDelayedClaim",
            "WitnessNeverCompleteBothClaims",
            "WitnessNeverReachRuntimeHalt",
            "WitnessNeverUpgradeAndRejectDowngrade",
            "WitnessNeverFreshBadConfigNonAlarm",
            "WitnessNeverDetectCoordRollback",
            "WitnessNeverAckAlarmAndRecover",
        ]:
            tasks.append((witness, "ClientSession", hdr + f"INVARIANT {witness}\n", witness, "invariant", None))

        # 2. Non-vacuity negative mutants
        tasks.append(make_mutant(
            work,
            "MutUnfencedCommitSync",
            [("  /\\ IF ~IsFencedOp(t, tabSyncEpoch[t]) THEN\n       \\* Fenced out: discard stale sync result, make ZERO durable writes.",
              "  /\\ IF FALSE THEN\n       \\* MUTANT: fencing disabled on CommitSync")],
            "NoStaleActorEffects",
        ))
        tasks.append(make_mutant(
            work,
            "MutIgnoreRollback",
            [("       /\\ tabSyncTarget[t] >= storedPin\n", "")],
            "PinMonotonic",
            kind="action",
        ))
        tasks.append(make_mutant(
            work,
            "MutAutoRejectUnknown",
            [("       /\\ slot0Status' =\n            IF slot0Status \\in {\"posting\", \"unknown\", \"rejected\"} /\\ coordClaim0 = \"landed\"\n              THEN \"confirmed\"\n              ELSE slot0Status",
              "       /\\ slot0Status' =\n            IF slot0Status \\in {\"posting\", \"unknown\"}\n              THEN (IF coordClaim0 = \"landed\" THEN \"confirmed\" ELSE \"rejected\")\n              ELSE slot0Status")],
            "NoDoubleClaimAfterLanded",
        ))
        tasks.append(make_mutant(
            work,
            "MutUnfencedBeginSync",
            [("BeginSync(t) ==\n  /\\ tabGate[t] \\in {\"ready\", \"offline\"}\n  /\\ tabClaim[t] = \"idle\"\n  /\\ tabSyncEpoch[t] = 0\n  /\\ storedAlarm = FALSE\n  /\\ storedTransport = \"Direct\"\n  /\\ now >= tabTrapBackoff[t]\n  /\\ IsFencedOwner(t)",
              "BeginSync(t) ==\n  /\\ tabGate[t] \\in {\"ready\", \"offline\"}\n  /\\ tabClaim[t] = \"idle\"\n  /\\ tabSyncEpoch[t] = 0\n  /\\ storedAlarm = FALSE\n  /\\ storedTransport = \"Direct\"\n  /\\ now >= tabTrapBackoff[t]")],
            "NoStaleActorEffects",
        ))
        tasks.append(make_mutant(
            work,
            "MutUnfencedStartClaimProof",
            [("StartClaimProof(t, slot) ==\n  /\\ slot \\in {0, 1}\n  /\\ tabGate[t] = \"ready\"\n  /\\ tabClaim[t] = \"idle\"\n  /\\ tabSyncEpoch[t] = 0\n  /\\ storedAlarm = FALSE\n  /\\ storedTransport = \"Direct\"\n  /\\ IsFencedOwner(t)",
              "StartClaimProof(t, slot) ==\n  /\\ slot \\in {0, 1}\n  /\\ tabGate[t] = \"ready\"\n  /\\ tabClaim[t] = \"idle\"\n  /\\ tabSyncEpoch[t] = 0\n  /\\ storedAlarm = FALSE\n  /\\ storedTransport = \"Direct\"")],
            "NoStaleActorEffects",
        ))
        tasks.append(make_mutant(
            work,
            "MutUnfencedSyncWasmTrap",
            [("SyncWasmTrap(t) ==\n  /\\ tabSyncEpoch[t] > 0\n  /\\ tabGate[t] \\in {\"ready\", \"offline\"}\n  /\\ storedAlarm = FALSE\n  /\\ IsFencedOp(t, tabSyncEpoch[t])",
              "SyncWasmTrap(t) ==\n  /\\ tabSyncEpoch[t] > 0\n  /\\ tabGate[t] \\in {\"ready\", \"offline\"}\n  /\\ storedAlarm = FALSE")],
            "NoStaleActorEffects",
        ))
        tasks.append(make_mutant(
            work,
            "MutUnfencedBeginPostClaim",
            [("  /\\ tabClaim[t] = (IF slot = 0 THEN \"proving_0\" ELSE \"proving_1\")\n  /\\ IF ~IsFencedOp(t, tabClaimEpoch[t]) THEN",
              "  /\\ tabClaim[t] = (IF slot = 0 THEN \"proving_0\" ELSE \"proving_1\")\n  /\\ IF FALSE THEN")],
            "NoStaleActorEffects",
        ))
        tasks.append(make_mutant(
            work,
            "MutUnfencedFinishPostClaim",
            [("  /\\ tabClaim[lockOwner] \\notin {\"posting_0\", \"posting_1\"}\n", ""),
             ("  /\\ tabClaim[t] = (IF slot = 0 THEN \"posting_0\" ELSE \"posting_1\")\n  /\\ IF ~IsFencedOp(t, tabClaimEpoch[t]) THEN",
              "  /\\ tabClaim[t] = (IF slot = 0 THEN \"posting_0\" ELSE \"posting_1\")\n  /\\ IF FALSE THEN")],
            "NoStaleActorEffects",
        ))
        tasks.append(make_mutant(
            work,
            "MutLeaseBackwardClock",
            [("ResolvedLastActiveAt(at) == Max(leaseLastActive, at)",
              "ResolvedLastActiveAt(at) == at")],
            "LeaseMonotonic",
            kind="action",
        ))
        tasks.append(make_mutant(
            work,
            "MutOhttpDirectLeak",
            [("BeginBootSync(t, cfgVer) ==\n  /\\ cfgVer \\in minVersion..MaxVersion\n  /\\ tabGate[t] = \"booting\"\n  /\\ tabSyncEpoch[t] = 0\n  /\\ storedAlarm = FALSE\n  /\\ storedTransport = \"Direct\"",
              "BeginBootSync(t, cfgVer) ==\n  /\\ cfgVer \\in minVersion..MaxVersion\n  /\\ tabGate[t] = \"booting\"\n  /\\ tabSyncEpoch[t] = 0\n  /\\ storedAlarm = FALSE")],
            "NoForbiddenDirectRequests",
        ))
        tasks.append(make_mutant(
            work,
            "MutAlarmDirectLeak",
            [("OpenTab(t) ==\n  /\\ tabGate[t] = \"closed\"\n  /\\ IF storedAlarm THEN",
              "OpenTab(t) ==\n  /\\ tabGate[t] = \"closed\"\n  /\\ IF FALSE THEN"),
             ("BeginBootSync(t, cfgVer) ==\n  /\\ cfgVer \\in minVersion..MaxVersion\n  /\\ tabGate[t] = \"booting\"\n  /\\ tabSyncEpoch[t] = 0\n  /\\ storedAlarm = FALSE",
              "BeginBootSync(t, cfgVer) ==\n  /\\ cfgVer \\in minVersion..MaxVersion\n  /\\ tabGate[t] = \"booting\"\n  /\\ tabSyncEpoch[t] = 0")],
            "NoForbiddenDirectRequests",
        ))
        tasks.append(make_mutant(
            work,
            "MutMultiHandleSameOpen",
            [("  /\\ ~SiblingUsedOpen(slot, oid)\n", "")],
            "MultiHandleSeparation",
        ))
        tasks.append(make_mutant(
            work,
            "MutRolloverSameOpen",
            [("  /\\ joinedOpen # oid\n", "")],
            "RolloverSeparation",
        ))
        tasks.append(make_mutant(
            work,
            "MutWrapOverCap",
            [("  /\\ WrapsUsedIn(oid) < MaxWraps",
              "  /\\ WrapsUsedIn(oid) <= MaxWraps")],
            "PeerWrapCapPerOpen",
        ))
        tasks.append(make_mutant(
            work,
            "MutProtocolDowngrade",
            [("BeginBootSync(t, cfgVer) ==\n  /\\ cfgVer \\in minVersion..MaxVersion",
              "BeginBootSync(t, cfgVer) ==\n  /\\ cfgVer \\in 1..MaxVersion")],
            "NoProtocolDowngrade",
        ))
        tasks.append(make_mutant(
            work,
            "MutSingleFencedWriterLeak",
            [("YieldLock(t) ==\n  /\\ lockOwner = t\n  /\\ yieldRequested = TRUE\n  /\\ tabGate[t] \\in {\"booting\", \"ready\", \"offline\"}\n  /\\ tabClaim[t] \\notin {\"posting_0\", \"posting_1\"}\n  /\\ lockOwner' = NoTab\n  /\\ yieldRequested' = FALSE\n  /\\ tabGate' = [tabGate EXCEPT ![t] = \"parked\"]\n  /\\ tabClaim' = [tabClaim EXCEPT ![t] = \"idle\"]\n  /\\ tabClaimEpoch' = [tabClaimEpoch EXCEPT ![t] = 0]\n  /\\ tabEpoch' = [tabEpoch EXCEPT ![t] = 0]",
              "YieldLock(t) ==\n  /\\ lockOwner = t\n  /\\ yieldRequested = TRUE\n  /\\ tabGate[t] \\in {\"booting\", \"ready\", \"offline\"}\n  /\\ tabClaim[t] \\notin {\"posting_0\", \"posting_1\"}\n  /\\ lockOwner' = NoTab\n  /\\ yieldRequested' = FALSE\n  /\\ tabGate' = [tabGate EXCEPT ![t] = \"parked\"]\n  /\\ tabClaim' = [tabClaim EXCEPT ![t] = \"idle\"]\n  /\\ tabClaimEpoch' = [tabClaimEpoch EXCEPT ![t] = 0]\n  /\\ tabEpoch' = tabEpoch")],
            "SingleFencedWriter",
        ))

        if not skip_baseline:
            print(run_tlc(work, "ClientSessionBaseline", "ClientSession", CFG, expected=None, exact_states=9714160), flush=True)

        env_jobs = os.environ.get("TLC_JOBS")
        max_workers = int(env_jobs) if env_jobs else min(len(tasks), max(1, (os.cpu_count() or 4) // 2))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futs = [pool.submit(run_tlc, work, *t) for t in tasks]
            for f in futs:
                print(f.result(), flush=True)


if __name__ == "__main__":
    main()
