"""Run the BTQ block weight proof and flag edits to the reviewed C++ expressions."""
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
SRC = HERE.parent / "src"


def require_fragment(filename, fragment):
    # A review tripwire only. This does not parse C++ or establish semantics.
    source = (SRC / filename).read_text(encoding="utf-8")
    if " ".join(source.split()).count(" ".join(fragment.split())) != 1:
        raise SystemExit(f"Review the block weight proof against {filename}: {fragment.strip()}")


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
    subprocess.run(["lake", "build"], cwd=HERE, check=True)
    subprocess.run(["lake", "env", "lean", "-DwarningAsError=true", "Audit.lean"], cwd=HERE, check=True)


if __name__ == "__main__":
    main()
