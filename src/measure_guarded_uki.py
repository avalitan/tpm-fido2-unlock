#!/usr/bin/env python3
"""Predict candidate UKI PCRs from a reviewed running boot."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import socket
import subprocess
import tempfile

import pefile
import yaml


VARIABLES = Path("/sys/firmware/efi/efivars")
GLOBAL_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
SYSTEMD_GUID = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
TPM = "device:/dev/tpmrm0"
PCRLOCK = "/run/current-system/sw/lib/systemd/systemd-pcrlock"


def run(*args):
    return subprocess.check_output(args, text=True)


def extend(previous, digest):
    return hashlib.sha256(previous + digest).digest()


def measurement(record, algorithm_key, digest_key):
    value, = [
        item[digest_key] for item in record[algorithm_key]
        if item.get("hashAlg", item.get("AlgorithmId")) == "sha256"
    ]
    return bytes.fromhex(value)


def replay(digests):
    result = bytes(32)
    for digest in digests:
        result = extend(result, digest)
    return result


def image_records(command, image, output):
    run(PCRLOCK, command, image, f"--pcrlock={output}")
    return json.loads(output.read_text())["records"]


def reviewed_entry(entry, state, prefix):
    if entry == f"{prefix}-recovery.efi":
        return state / entry, None
    if entry == f"{prefix}-guarded.efi":
        return state / entry, state / "expected-guarded-pcrs.json"
    if re.fullmatch(rf"{re.escape(prefix)}-guarded-[a-z0-9][a-z0-9-]*\.efi", entry):
        work = state / "updates" / Path(entry).stem
        return work / "signed.efi", work / "expected-pcrs.json"
    raise SystemExit("Boot a reviewed recovery or guarded UKI first.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--settings", type=Path, required=True)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--system", type=Path, help="Require the candidate to boot this exact NixOS generation.")
    args = parser.parse_args()
    settings = json.loads(args.settings.read_text())
    state = Path(settings["stateDir"])
    esp = Path(settings["esp"])
    prefix = settings["entryPrefix"]
    if socket.gethostname() != settings["hostName"]:
        raise SystemExit("Run this on the configured host.")
    source = run("findmnt", "-nro", "SOURCE", "--mountpoint", esp).strip()
    if Path(source).resolve(strict=True) != Path(settings["espDevice"]).resolve(strict=True):
        raise SystemExit("The mounted EFI partition does not match the configured device.")
    for variable, expected in (("SecureBoot", b"\x01"), ("SetupMode", b"\x00")):
        if (VARIABLES / f"{variable}-{GLOBAL_GUID}").read_bytes()[4:] != expected:
            raise SystemExit("Secure Boot must be enforced.")
    entry_bytes = (VARIABLES / f"LoaderEntrySelected-{SYSTEMD_GUID}").read_bytes()[4:]
    entry = entry_bytes.decode("utf-16-le").rstrip("\0")
    reviewed, expected_file = reviewed_entry(entry, state, prefix)

    loader = esp / "EFI/systemd/systemd-bootx64.efi"
    active = esp / "EFI/Linux" / entry
    guarded = args.candidate or state / f"{prefix}-guarded.efi"
    for deployed, reviewed in (
        (loader, state / f"{prefix}-systemd-boot.efi"),
        (active, reviewed),
    ):
        if deployed.read_bytes() != reviewed.read_bytes():
            raise SystemExit(f"Installed file differs from the reviewed image: {deployed}")
    for image in (loader, active, guarded):
        run("sbverify", "--cert", settings["dbCertificate"], image)
    if args.system is not None:
        image = pefile.PE(str(guarded))
        section, = [section for section in image.sections if section.Name.rstrip(b"\0") == b".cmdline"]
        cmdline = section.get_data().rstrip(b"\0").decode().split()
        if [arg for arg in cmdline if arg.startswith("init=")] != [f"init={args.system}/init"]:
            raise SystemExit("Signed UKI does not boot the supplied generation.")

    log = "/sys/kernel/security/tpm0/binary_bios_measurements"
    events = yaml.safe_load(run("tpm2_eventlog", log))["events"]
    live = yaml.safe_load(run("tpm2_pcrread", "-T", TPM, "sha256:4,7,11"))["sha256"]
    boot_events = [event for event in events if event["EventType"] != "EV_NO_ACTION"]
    hashes = {}
    for pcr in (4, 7, 11):
        selected = [event for event in boot_events if event["PCRIndex"] == pcr]
        hashes[pcr] = [measurement(event, "Digests", "Digest") for event in selected]
        if replay(hashes[pcr]) != live[pcr].to_bytes(32, "big"):
            raise SystemExit(f"Firmware log does not reproduce live PCR {pcr}.")
    if expected_file is not None:
        expected = json.loads(expected_file.read_text())
        if any(f"{live[pcr]:064x}" != expected[str(pcr)] for pcr in (4, 7, 11)):
            raise SystemExit("The guarded boot does not match its approved PCRs.")
    if [event["EventType"] for event in boot_events if event["PCRIndex"] == 4] != [
        "EV_EFI_ACTION",
        "EV_SEPARATOR",
        "EV_EFI_BOOT_SERVICES_APPLICATION",
        "EV_EFI_BOOT_SERVICES_APPLICATION",
    ]:
        raise SystemExit("PCR 4 does not contain the reviewed boot chain.")

    with tempfile.TemporaryDirectory(prefix="guarded-uki-") as directory:
        temp = Path(directory)
        for image, expected in zip((loader, active), hashes[4][-2:]):
            record, = image_records("lock-pe", image, temp / f"{image.name}.json")
            if measurement(record, "digests", "digest") != expected:
                raise SystemExit(f"TPM log does not match the reviewed boot image: {image}")

        records = image_records("lock-uki", guarded, temp / "guarded.json")
        if any(record["pcr"] not in (4, 11) for record in records):
            raise SystemExit("Unexpected guarded UKI measurement profile.")
        image_record, = [record for record in records if record["pcr"] == 4]
        sections = [record for record in records if record["pcr"] == 11]
        if not sections:
            raise SystemExit("Guarded UKI has no measured sections.")
        predicted = {
            "4": extend(replay(hashes[4][:-1]), measurement(image_record, "digests", "digest")).hex(),
            "7": replay(hashes[7]).hex(),
            "11": replay(measurement(record, "digests", "digest") for record in sections).hex(),
        }

    output = args.output or state / "expected-guarded-pcrs.json"
    with output.open("x") as handle:
        json.dump(predicted, handle, indent=2)
        handle.write("\n")
    print(f"Verified {entry} and wrote expected guarded PCRs to {output}")


if __name__ == "__main__":
    main()
