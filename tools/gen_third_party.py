#!/usr/bin/env python3
"""packaging/THIRD-PARTY.md dosyasını `cargo metadata --locked` çıktısından üretir."""

import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def main() -> int:
    meta = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--locked", "--format-version", "1"],
            cwd=REPO,
        )
    )
    ws = set(meta.get("workspace_members", []))
    pkgs = [p for p in meta["packages"] if p["id"] not in ws and p.get("source")]
    pkgs.sort(key=lambda p: (p["name"].lower(), p["version"]))
    lines = [
        "# Üçüncü taraf bileşenler",
        "",
        "mebbypass ikilisi, `Cargo.lock` dosyasında kilitli aşağıdaki üçüncü taraf",
        "Rust paketlerini statik olarak bağlar. Bu paketlerin her biri kendi lisansıyla",
        "dağıtılır; lisans kimlikleri paketlerin kendi kayıtlarından (crates.io) alınmıştır.",
        "Tam lisans metinleri ilgili paketin kayıt sayfasında bulunur. Bu liste",
        "`cargo metadata --locked` çıktısından üretilmiştir.",
        "",
        "| Paket | Sürüm | Lisans |",
        "|---|---|---|",
    ]
    for p in pkgs:
        lic = p.get("license") or "—"
        lines.append(f"| {p['name']} | {p['version']} | {lic} |")
    lines.append("")
    out = REPO / "packaging" / "THIRD-PARTY.md"
    out.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print(f"{len(pkgs)} paket yazıldı: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
