"""Run Zeek offline on a PCAP and return parsed JSON logs."""
import subprocess
from pathlib import Path


def run_zeek(pcap: Path, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["zeek", "-C", "-r", str(pcap.resolve()), "LogAscii::use_json=T"],
        cwd=out_dir,
        check=True,
    )
    return out_dir
