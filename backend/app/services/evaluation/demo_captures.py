"""Generate repeatable, explicitly synthetic captures for a controlled demo."""

from __future__ import annotations

import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from scapy.utils import PcapReader, wrpcap

from app.services.evaluation.dataset import TEST_SAMPLES, write_capture


def generate_demo_captures(output_dir: Path) -> tuple[Path, Path]:
    """Write a benign 20-flow capture and a known port-scan pattern capture."""
    output_dir.mkdir(parents=True, exist_ok=True)
    benign_path = output_dir / "sentinel-demo-benign-synthetic.pcap"
    attack_path = output_dir / "sentinel-demo-port-scan-synthetic.pcap"
    benign_samples = [
        sample
        for sample in TEST_SAMPLES
        if sample.pattern == "normal_tcp"
    ][:3] + [
        sample
        for sample in TEST_SAMPLES
        if sample.pattern == "normal_udp"
    ][:2]
    attack_sample = next(
        sample for sample in TEST_SAMPLES if sample.pattern == "port_scan_pattern"
    )

    with TemporaryDirectory(prefix="sentinel-demo-captures-") as temporary_dir:
        temporary = Path(temporary_dir)
        benign_packets = []
        for index, sample in enumerate(benign_samples):
            sample_path = temporary / f"benign-{index}.pcap"
            write_capture(sample, sample_path)
            with PcapReader(str(sample_path)) as reader:
                benign_packets.extend(reader)
        wrpcap(str(benign_path), benign_packets)
        write_capture(attack_sample, attack_path)
    return benign_path, attack_path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("storage/demo-captures"),
        help="directory for generated PCAP files (default: storage/demo-captures)",
    )
    args = parser.parse_args()
    benign, attack = generate_demo_captures(args.output_dir)
    print(f"Synthetic benign training capture: {benign}")
    print(f"Synthetic port-scan capture: {attack}")
    print("These are deterministic Scapy recipes, not public or real-world captures.")


if __name__ == "__main__":
    main()
