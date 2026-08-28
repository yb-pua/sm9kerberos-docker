"""递归生成验证产物哈希清单。"""

import argparse
import hashlib
import json
import os
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args()
    out = Path(args.out_dir)
    entries = {}
    for path in sorted(p for p in out.rglob("*") if p.is_file()):
        rel = path.relative_to(out).as_posix()
        if rel == "01_manifest.json":
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        entries[rel] = {"sha256": digest[:16], "bytes": path.stat().st_size}
    manifest = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "validation_id": out.name,
        "files": entries,
    }
    target = out / "01_manifest.json"
    target.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                      encoding="utf-8")
    print(json.dumps(manifest, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
