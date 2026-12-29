"""Compare the executable Lean models with BTQ Core's own compiled functions.

From the repository root, build src/test/test_btq and run python3 formal/compare.py.
The additional Boost fixtures link against the same objects as the test binary.
The C++ and Lean evaluators generate independent transcripts, one row per case.
"""
import argparse
import difflib
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
VECTORS = HERE / "compare"


def run(cmd, cwd=HERE):
    p = subprocess.run(cmd, cwd=cwd, encoding="utf-8", stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT)
    if p.returncode:
        raise SystemExit(p.stdout[-6000:] or f"{cmd[0]} failed")
    return p.stdout


def rows(s, name):
    prefix = f"BTQ_VECTOR {name} "
    result = [line[len(prefix):] for line in s.splitlines() if line.startswith(prefix)]
    if not result or any(" " not in r for r in result):
        raise SystemExit(f"No usable transcript for {name}:\n{s[-500:]}")
    if len({r.split()[0] for r in result}) != len(result):
        raise SystemExit(f"Duplicate case identifier for {name}")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("models", nargs="*", help="defaults to all pairs")
    parser.add_argument("--build-dir", type=Path, default=HERE.parent,
                        help="configured BTQ tree with the same src/ revision and a built test/test_btq")
    parser.add_argument("--lean-only", action="store_true", help="check Lean against the recorded transcript digests")
    parser.add_argument("--save", type=Path, help="optional directory for matched transcripts")
    args = parser.parse_args()
    src = (args.build_dir / "src").resolve()
    if not args.lean_only and not ((src / "Makefile").is_file() and (src / "test/test_btq").is_file()):
        raise SystemExit("Build test/test_btq in src first (GNU make, native build).")
    if not args.lean_only and src != (HERE.parent / "src").resolve():
        trees = []
        for tree in (HERE.parent / "src", src):
            if run(["git", "status", "--porcelain", "-uno", "--", "."], tree):
                raise SystemExit(f"Tracked source edits in {tree}")
            trees.append(run(["git", "rev-parse", "HEAD:src"], tree).strip())
        if trees[0] != trees[1]:
            raise SystemExit("The C++ source trees differ.")
    cpp = {p.stem for p in VECTORS.glob("*.cpp")}
    lean = {p.stem for p in VECTORS.glob("*.lean")}
    # Core requires lowercase C++ filenames. Keep Lean names for case IDs.
    expected_cpp = {name.lower() for name in lean}
    if len(expected_cpp) != len(lean):
        raise SystemExit("Ambiguous model names after lowercasing")
    if not cpp or cpp != expected_cpp:
        raise SystemExit(f"Missing comparison pairs: {sorted(cpp ^ expected_cpp)}")
    models = sorted(set(args.models) or lean)
    if set(models) - lean:
        raise SystemExit(f"Available models: {sorted(lean)}")
    run(["lake", "build"])
    with tempfile.TemporaryDirectory(prefix="btq-compare-") as tmp:
        if not args.lean_only:
            run(["make", "-s", "-C", str(src), "-f", "Makefile", "-f", str(HERE / "compare.mk"),
                 f"VECTOR_DIR={VECTORS}", f"VECTOR_BUILD={tmp}", f"VECTOR_NAMES={' '.join(m.lower() for m in models)}",
                 "btq-compare"])
        total = 0
        for name in models:
            expected = rows(run(["lake", "env", "lean", "-DwarningAsError=true", "--run",
                                 f"compare/{name}.lean"]), name)
            if not args.lean_only:
                observed = rows(run([f"{tmp}/btq-compare", f"--run_test=btq_compare_{name}",
                                     "--color_output=no", "--report_level=short"], src), name)
                if observed != expected:
                    changes = difflib.unified_diff(expected, observed, "Lean", "Core", lineterm="")
                    raise SystemExit(f"Disagreement in {name}\n" + "\n".join(changes)[:2000])
            transcript = ("\n".join(expected) + "\n").encode()
            spec = json.loads((HERE / "checks" / f"{name}.json").read_text(encoding="utf-8"))["transcript"]
            if len(expected) != spec["rows"] or hashlib.sha256(transcript).hexdigest() != spec["sha256"]:
                raise SystemExit(f"{name}: recorded transcript differs. Review C++ and Lean before re-recording.")
            total += len(expected)
            if args.save:
                args.save.mkdir(parents=True, exist_ok=True)
                (args.save / f"{name}.txt").write_bytes(transcript)
            source = "recorded digest" if args.lean_only else "compiled Core and recorded digest"
            print(f"{name}: {len(expected)} matched {source}")
        print(f"Total: {total} matched across {len(models)} model(s)")


if __name__ == "__main__":
    main()
