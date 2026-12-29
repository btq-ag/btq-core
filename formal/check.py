"""Run the BTQ consensus proofs and flag edits to the reviewed C++ expressions."""
import json
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent
SRC = HERE.parent / "src"


def require_fragment(filename, fragment, *, count=1):
    # A review tripwire only. This does not parse C++ or establish semantics.
    source = (SRC / filename).read_text(encoding="utf-8")
    if " ".join(source.split()).count(" ".join(fragment.split())) != count:
        raise SystemExit(f"Review the Lean model against {filename}: {fragment.strip()}")


def check_modules():
    """Pair each additional model with its C++ checks and public theorem list."""
    models = {p.stem for p in (HERE / "BTQ/Consensus").glob("*.lean")} - {"BlockWeight"}
    checks = {p.stem: p for p in (HERE / "checks").glob("*.json")}
    if models != checks.keys():
        raise SystemExit(f"Unpaired model or check file: {sorted(models ^ checks.keys())}")

    imports = []
    required = []
    for name, path in sorted(checks.items()):
        spec = json.loads(path.read_text(encoding="utf-8"))
        if not spec["source"] or not spec["theorems"]:
            raise SystemExit(f"Missing source checks or theorem names in {path}")
        for filename, fragments in spec["source"].items():
            for fragment in fragments:
                if isinstance(fragment, str):
                    require_fragment(filename, fragment)
                else:
                    require_fragment(filename, fragment["code"], count=fragment["count"])
        for ident in [name, *spec["theorems"]]:
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", ident):
                raise SystemExit(f"Invalid Lean identifier in {path}")
        imports.append(f"import BTQ.Consensus.{name}")
        required.extend(f"BTQ.{name}.{thm}" for thm in spec["theorems"])
    return imports, required


def main():
    require_fragment("consensus/consensus.h", "static const unsigned int MAX_BLOCK_WEIGHT = 8000000;")
    require_fragment("consensus/consensus.h", "static const int WITNESS_SCALE_FACTOR = 16;")
    require_fragment("consensus/validation.h", """
        static inline int64_t GetBlockWeight(const CBlock& block)
        {
            return ::GetSerializeSize(block, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS)
                * (WITNESS_SCALE_FACTOR - 1) + ::GetSerializeSize(block, PROTOCOL_VERSION);
        }""")
    require_fragment("validation.cpp", """
        size_t nBlockSize = ::GetSerializeSize(block, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS);
        size_t nBlockWeight = nBlockSize * WITNESS_SCALE_FACTOR;
        if (block.vtx.empty() || block.vtx.size() * WITNESS_SCALE_FACTOR > MAX_BLOCK_WEIGHT ||
            nBlockWeight > MAX_BLOCK_WEIGHT)""")
    require_fragment("validation.cpp", "if (GetBlockWeight(block) > MAX_BLOCK_WEIGHT) {")
    imports, required = check_modules()
    subprocess.run(["lake", "build"], cwd=HERE, check=True)
    # A single import environment lets the kernel replay all modules together.
    # Keep generated inputs in memory so parallel checks leave no source edits.
    audit = (HERE / "Audit.lean").read_text(encoding="utf-8")
    if audit.count("-- additional theorems") != 1:
        raise SystemExit("Missing theorem list marker in Audit.lean")
    names = "".join(f",``{n}" for n in required)
    audit = audit.replace("-- additional theorems", names)
    subprocess.run(
        ["lake", "env", "lean", "-DwarningAsError=true", "--stdin"],
        cwd=HERE, input="\n".join([*imports, audit]), encoding="utf-8", check=True,
    )


if __name__ == "__main__":
    main()
