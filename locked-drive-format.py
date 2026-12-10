#!/usr/bin/env python3
"""Locked Drive Format: APFS Encrypted + dual Keychain unlock on this Mac.

This is not a new kernel filesystem. It formats an external disk as APFS
with AES-XTS, a 20-letter volume key, and a 256-bit recovery key stored in
this Mac's Keychain (ThisDeviceOnly). The recovery key wraps the letter key
with AES-256-GCM so either secret can unlock the volume.
"""

from __future__ import annotations

import json
import math
import os
import plistlib
import re
import secrets
import string
import subprocess
import sys
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

HERE = Path(__file__).resolve().parent
KEYCHAIN_BIN = HERE / "keychain-store"
LETTER_SERVICE = "com.nickolas.LockedDriveFormat.letter-key"
RECOVERY_SERVICE = "com.nickolas.LockedDriveFormat.recovery-key"
WRAP_SERVICE = "com.nickolas.LockedDriveFormat.wrapped-letter"
MARKER_NAME = ".LockedDriveFormat.json"
FORMAT_VERSION = 1
LETTER_ALPHABET = string.ascii_letters


def console_user():
    import pwd

    return pwd.getpwuid(os.stat("/dev/console").st_uid)


def mac_user_home() -> Path:
    if os.geteuid() == 0:
        try:
            return Path(console_user().pw_dir)
        except (OSError, KeyError):
            pass
    return Path.home()


USER_HOME = str(mac_user_home())
KEY_FILE = Path(USER_HOME) / "Library/Application Support/LockedDriveFormat/LockedDrive.ldfkey"
PROTECT_FILE = Path(USER_HOME) / "Library/Application Support/LockedDriveFormat/local.forbidden.json"


def load_protect() -> dict:
    if not PROTECT_FILE.is_file():
        return {}
    try:
        data = json.loads(PROTECT_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        die(f"{PROTECT_FILE} is unreadable ({exc}); fix it before formatting")
    if not isinstance(data, dict):
        die(f"{PROTECT_FILE} must be a JSON object")
    return data


def forbidden_volume_names() -> set[str]:
    names = {"macintosh hd", "macintosh hd - data"}
    extra = load_protect().get("forbiddenNames") or []
    names.update(str(n).lower() for n in extra)
    return names


def forbidden_serials() -> set[str]:
    return {str(s).upper() for s in (load_protect().get("forbiddenSerials") or [])}


def forbidden_usb() -> set[tuple[str, str]]:
    out: set[tuple[str, str]] = set()
    for item in load_protect().get("forbiddenUSB") or []:
        text = str(item).lower().replace("0x", "")
        if ":" in text:
            vendor, product = text.split(":", 1)
            out.add((vendor, product))
    return out


def forbidden_name_fragments() -> tuple[str, ...]:
    return tuple(str(s).lower() for s in (load_protect().get("forbiddenNameFragments") or []) if str(s).strip())


def die(message: str, code: int = 1) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(code)


def run(
    argv: list[str],
    *,
    input_text: str | None = None,
    check: bool = True,
    cwd: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        input=input_text,
        text=True,
        capture_output=True,
        check=check,
        cwd=cwd,
    )


def diskutil_plist(args: list[str]) -> dict:
    if args and args[0] == "apfs" and len(args) >= 2:
        argv = ["/usr/sbin/diskutil", "apfs", args[1], "-plist", *args[2:]]
    else:
        argv = ["/usr/sbin/diskutil", args[0], "-plist", *args[1:]]
    proc = run(argv, check=False)
    if proc.returncode != 0:
        die((proc.stderr or proc.stdout).strip() or f"diskutil {' '.join(args)} failed")
    return plistlib.loads(proc.stdout.encode())


def disk_info(identifier: str) -> dict:
    return diskutil_plist(["info", identifier])


def is_internal(info: dict) -> bool:
    location = str(info.get("DeviceLocation") or "")
    protocol = str(info.get("BusProtocol") or info.get("Protocol") or "")
    if location.lower() == "internal":
        return True
    if "apple fabric" in protocol.lower():
        return True
    if info.get("Internal"):
        return True
    return False


def _walk_names(node: dict, names: list[str]) -> None:
    if name := node.get("VolumeName") or node.get("Name"):
        names.append(str(name))
    for part in node.get("Partitions", []) or []:
        _walk_names(part, names)
    for apfs in node.get("APFSVolumes", []) or []:
        _walk_names(apfs, names)


def volume_names_on(whole: str) -> list[str]:
    names: list[str] = []
    listing = diskutil_plist(["list", whole])
    for disk in listing.get("AllDisksAndPartitions", []):
        _walk_names(disk, names)
    apfs = diskutil_plist(["apfs", "list"])
    for container in apfs.get("Containers", []) or []:
        stores = container.get("PhysicalStores") or []
        store_ids = [str(s.get("DeviceIdentifier") or "") for s in stores]
        cref = str(container.get("ContainerReference") or "")
        on_this = cref == whole or any(sid == whole or sid.startswith(whole + "s") for sid in store_ids)
        if not on_this:
            continue
        for vol in container.get("Volumes") or []:
            if name := vol.get("Name"):
                names.append(str(name))
    seen: set[str] = set()
    unique: list[str] = []
    for name in names:
        key = name.lower()
        if key not in seen:
            seen.add(key)
            unique.append(name)
    return unique


def _hex_id(value: str) -> str:
    token = str(value or "").strip().split()[0] if value else ""
    return token.lower().replace("0x", "")


def _walk_usb(obj: object, devices: list[dict]) -> None:
    if isinstance(obj, dict):
        serial = str(
            obj.get("USBDeviceKeySerialNumber")
            or obj.get("serial_num")
            or obj.get("serial_number")
            or ""
        )
        vendor = _hex_id(str(obj.get("USBDeviceKeyVendorID") or obj.get("vendor_id") or ""))
        product = _hex_id(str(obj.get("USBDeviceKeyProductID") or obj.get("product_id") or ""))
        name = str(obj.get("_name") or obj.get("name") or "")
        if vendor or serial or product:
            devices.append({"name": name, "serial": serial, "vendor": vendor, "product": product})
        for value in obj.values():
            _walk_usb(value, devices)
    elif isinstance(obj, list):
        for item in obj:
            _walk_usb(item, devices)


@lru_cache(maxsize=1)
def usb_devices() -> list[dict]:
    proc = run(["/usr/sbin/system_profiler", "SPUSBHostDataType", "SPUSBDataType", "-json"], check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        return []
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []
    devices: list[dict] = []
    _walk_usb(payload, devices)
    return devices


def iomedia_name(whole: str) -> str:
    proc = run(["/usr/sbin/ioreg", "-c", "IOMedia", "-r", "-l", "-w", "0"], check=False)
    if proc.returncode != 0:
        return ""
    blocks = proc.stdout.split("+-o ")
    needle = f'"BSD Name" = "{whole}"'
    for block in blocks:
        if needle not in block:
            continue
        first = block.split("\n", 1)[0]
        return re.sub(r"\s+<class IOMedia.*", "", first).strip()
    return ""


def usb_serial_and_ids(whole: str) -> tuple[str, str, str]:
    devices = usb_devices()
    media = iomedia_name(whole).lower()
    mapped = None
    if media:
        for device in devices:
            name = device["name"].lower()
            if name and (name in media or media in name):
                mapped = device
                break
    if mapped is None:
        return "", "", ""
    return mapped["serial"], mapped["vendor"], mapped["product"]


def forbidden_reason(
    identifier: str,
    info: dict | None = None,
    names: list[str] | None = None,
) -> str | None:
    if info is None:
        info = disk_info(identifier)
    if not info.get("WholeDisk"):
        identifier = str(info.get("ParentWholeDisk") or identifier)
        info = disk_info(identifier)
        names = None

    if is_internal(info):
        return f"{identifier} is internal and will not be formatted"
    if identifier == "disk0":
        return "disk0 is the internal SSD and will not be formatted"

    if names is None:
        names = volume_names_on(identifier)
    blocked_names = forbidden_volume_names()
    blocked_fragments = forbidden_name_fragments()
    blocked_serials = forbidden_serials()
    blocked_usb = forbidden_usb()
    for name in names:
        lowered = name.strip().lower()
        if lowered in blocked_names:
            return f"{identifier} holds {name!r} and will not be formatted"
        if any(fragment in lowered for fragment in blocked_fragments):
            return f"{identifier} is a blocked volume and will not be formatted"

    serial, vendor, product = usb_serial_and_ids(identifier)
    if serial.strip().upper() in blocked_serials or (vendor, product) in blocked_usb:
        return f"{identifier} is a blocked USB device and will not be formatted"
    blocked_vendors = {item_vendor for item_vendor, _product in blocked_usb}
    if vendor in blocked_vendors and not serial.strip():
        return f"{identifier} looks like a blocked USB device and its serial could not be verified"

    blocked_plugged = [
        d
        for d in usb_devices()
        if d["serial"].strip().upper() in blocked_serials or (d["vendor"], d["product"]) in blocked_usb
    ]
    if blocked_plugged and not serial:
        return (
            f"{identifier} could not be matched to a USB serial while a blocked USB "
            "is plugged in, so it will not be formatted"
        )
    return None


def require_external_whole_disk(identifier: str) -> dict:
    if not identifier.startswith("disk") or not identifier[4:].isdigit():
        die("Pass a whole-disk id such as disk8, not a partition like disk8s2")
    info = disk_info(identifier)
    if not info.get("WholeDisk"):
        die(f"{identifier} is not a whole disk. Pass the parent disk, for example disk8")
    if reason := forbidden_reason(identifier, info):
        die(reason)
    if not info.get("Writable"):
        die(f"{identifier} is not writable")
    return info


def generate_letter_key() -> str:
    return "".join(secrets.choice(LETTER_ALPHABET) for _ in range(20))


def generate_recovery_key() -> str:
    return secrets.token_hex(32)


def keychain_cmd(*args: str, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    if not KEYCHAIN_BIN.is_file():
        die(f"Missing {KEYCHAIN_BIN}. Compile KeychainStore.swift first.")
    argv = [str(KEYCHAIN_BIN), *args]
    if os.geteuid() == 0:
        pw = console_user()
        argv = [
            "/bin/launchctl",
            "asuser",
            str(pw.pw_uid),
            "/usr/bin/sudo",
            "-u",
            pw.pw_name,
            "-H",
            *argv,
        ]
    return run(argv, check=False, cwd=USER_HOME, input_text=input_text)


def drop_pending(account: str) -> None:
    for service in (LETTER_SERVICE, RECOVERY_SERVICE, WRAP_SERVICE):
        keychain_cmd("delete", service, account)


def store_keys(account: str, letter_key: str, recovery_key: str) -> None:
    for service, secret in ((LETTER_SERVICE, letter_key), (RECOVERY_SERVICE, recovery_key)):
        proc = keychain_cmd("put", service, account, input_text=secret)
        if proc.returncode != 0:
            die(proc.stderr.strip() or f"Could not store {service} in Keychain")
    wrapped = keychain_cmd(
        "wrap-put",
        WRAP_SERVICE,
        account,
        input_text=f"{recovery_key}\n{letter_key}\n",
    )
    if wrapped.returncode != 0:
        die(wrapped.stderr.strip() or "Could not wrap the 20-letter key with the recovery key")


def write_key_file(volume_uuid: str, name: str, letter_key: str, recovery_key: str) -> None:
    KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    proc = keychain_cmd(
        "write-ldfkey",
        str(KEY_FILE),
        volume_uuid,
        name,
        input_text=f"{letter_key}\n{recovery_key}\n",
    )
    if proc.returncode != 0:
        die(proc.stderr.strip() or f"Could not write {KEY_FILE}")
    os.chmod(KEY_FILE, 0o600)


def read_key_file() -> dict[str, str] | None:
    if not KEY_FILE.is_file():
        return None
    proc = keychain_cmd("read-ldfkey", str(KEY_FILE))
    if proc.returncode != 0:
        return None
    lines = proc.stdout.splitlines()
    if len(lines) < 3:
        return None
    return {
        "uuid": lines[0],
        "name": lines[1],
        "letter": lines[2],
        "recovery": lines[3] if len(lines) > 3 else "",
    }


def load_letter_key(account: str, *, recovery: bool = False) -> str:
    if not recovery:
        proc = keychain_cmd("get", LETTER_SERVICE, account)
        if proc.returncode == 0:
            return proc.stdout.rstrip("\r\n")
    rec = keychain_cmd("get", RECOVERY_SERVICE, account)
    if rec.returncode != 0:
        die(rec.stderr.strip() or "Unlock keys were not found in this Mac's Keychain")
    recovery_key = rec.stdout.rstrip("\r\n")
    proc = keychain_cmd("unwrap", WRAP_SERVICE, account, input_text=recovery_key + "\n")
    if proc.returncode != 0:
        die(proc.stderr.strip() or "Could not unwrap the 20-letter key")
    return proc.stdout.rstrip("\r\n")


def list_disks() -> None:
    listing = diskutil_plist(["list"])
    rows = []
    for disk in listing.get("AllDisksAndPartitions", []):
        ident = str(disk.get("DeviceIdentifier") or "")
        if not (ident.startswith("disk") and ident[4:].isdigit()):
            continue
        info = disk_info(ident)
        if not info.get("WholeDisk"):
            continue
        size = info.get("TotalSize") or disk.get("Size") or 0
        names = volume_names_on(ident)
        name = ", ".join(names) or "(no volume name)"
        reason = forbidden_reason(ident, info, names)
        status = "blocked" if reason else "eligible"
        loc = "Internal" if is_internal(info) else "External"
        rows.append((ident, loc, size, name, status, reason or "ok to format if you confirm"))
    if not rows:
        print("No whole disks found.")
        return
    print("Whole disks on this Mac:")
    print()
    for ident, loc, size, name, status, note in rows:
        gb = int(size) / 1_000_000_000
        print(f"  {ident:8}  {loc:10}  {gb:6.1f} GB  {name}")
        print(f"            {status}: {note}")
        print()
    print("This tool never formats the internal SSD. Extra blocked disks are in local.forbidden.json.")
    print("Format example:")
    print("  ./locked-drive-format.py format --disk disk8 --name LockedDrive --yes-erase-this-disk disk8")


def apfs_volume_after_erase(whole: str) -> tuple[str, str]:
    listing = diskutil_plist(["list", whole])
    for disk in listing.get("AllDisksAndPartitions", []):
        nodes = [disk, *(disk.get("Partitions") or [])]
        for node in nodes:
            for apfs in node.get("APFSVolumes", []) or []:
                ident = apfs.get("DeviceIdentifier")
                uuid = apfs.get("VolumeUUID") or apfs.get("DiskUUID")
                if ident:
                    return str(ident), str(uuid or ident)
    apfs = diskutil_plist(["apfs", "list"])
    for container in apfs.get("Containers", []) or []:
        stores = container.get("PhysicalStores") or []
        if not any(str(s.get("DeviceIdentifier") or "").startswith(whole) for s in stores):
            continue
        for vol in container.get("Volumes") or []:
            ident = vol.get("DeviceIdentifier")
            uuid = vol.get("APFSVolumeUUID")
            if ident:
                return str(ident), str(uuid or ident)
    die(f"Could not find an APFS volume on {whole} after erase")


def write_marker(mount: str, volume_uuid: str, name: str) -> None:
    payload = {
        "format": "LockedDriveFormat",
        "version": FORMAT_VERSION,
        "created": datetime.now(timezone.utc).isoformat(),
        "volumeName": name,
        "volumeUUID": volume_uuid,
        "dataCipher": "APFS AES-XTS",
        "letterKeyEntropyBits": round(20 * math.log2(len(LETTER_ALPHABET)), 1),
        "extraLayer": "LDFK key file (unique envelope) wrapping keys with AES-256-GCM, ThisDeviceOnly",
        "compression": "APFS transparent compression via compress-copy",
        "keysOnThisMac": True,
        "keysOnThisDrive": False,
    }
    path = Path(mount) / MARKER_NAME
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def format_disk(whole: str, name: str, confirm: str) -> None:
    if confirm != whole:
        die("--yes-erase-this-disk must match --disk exactly. Nothing was erased.")
    info = require_external_whole_disk(whole)
    size = int(info.get("TotalSize") or 0)
    print(f"About to ERASE all data on {whole} ({size / 1_000_000_000:.1f} GB) and format it as Locked Drive Format.")
    print("That is APFS Encrypted (AES-XTS) plus two unlock secrets stored only on this Mac.")

    letter_key = generate_letter_key()
    recovery_key = generate_recovery_key()
    pending_account = f"pending:{whole}:{secrets.token_hex(4)}"
    store_keys(pending_account, letter_key, recovery_key)

    erase = run(
        ["/usr/sbin/diskutil", "eraseDisk", "APFS", name, "GPT", whole],
        check=False,
    )
    if erase.returncode != 0:
        drop_pending(pending_account)
        die(erase.stderr.strip() or f"eraseDisk failed for {whole}")
    print(erase.stdout.strip())

    volume, volume_uuid = apfs_volume_after_erase(whole)
    encrypt = run(
        [
            "/usr/sbin/diskutil",
            "apfs",
            "encryptVolume",
            volume,
            "-user",
            "disk",
            "-stdinpassphrase",
        ],
        input_text=letter_key + "\n",
        check=False,
    )
    if encrypt.returncode != 0:
        die(
            (encrypt.stderr or encrypt.stdout).strip()
            + f"\nThe unlock keys are still in Keychain as account {pending_account}"
        )

    store_keys(volume_uuid, letter_key, recovery_key)
    write_key_file(volume_uuid, name, letter_key, recovery_key)
    drop_pending(pending_account)

    vol_info = disk_info(volume)
    mount = str(vol_info.get("MountPoint") or "")
    if not mount:
        unlock = run(
            [
                "/usr/sbin/diskutil",
                "apfs",
                "unlockVolume",
                volume,
                "-stdinpassphrase",
            ],
            input_text=letter_key + "\n",
            check=False,
        )
        if unlock.returncode != 0:
            print("Volume encrypted; could not remount to write the marker.", file=sys.stderr)
        else:
            mount = str(disk_info(volume).get("MountPoint") or "")
    if mount:
        write_marker(mount, volume_uuid, name)

    print()
    print("Format finished.")
    print(f"  Volume: {name} ({volume})")
    print(f"  Volume UUID: {volume_uuid}")
    print("  Data encryption: APFS AES-XTS")
    print("  Extra layer: LDFK key file + AES-256-GCM wrap + Keychain ThisDeviceOnly")
    print(f"  Key file: {KEY_FILE}")
    print()
    print("Unlock secrets were saved on THIS Mac (Keychain and the LDFK key file), not on the drive.")
    print("If this Mac is lost and you did not copy the keys, the drive cannot be opened.")
    print()
    print(f"  20-letter key: {letter_key}")
    print(f"  Recovery key:  {recovery_key}")
    print()
    print("Copy those two lines somewhere offline as well. Do not store them on this drive.")


def unlock_volume(target: str, *, recovery: bool = False) -> None:
    info = disk_info(target)
    volume_uuid = str(info.get("VolumeUUID") or info.get("APFSVolumeUUID") or "")
    if not volume_uuid:
        die(f"{target} has no Volume UUID. Pass the APFS volume, not the whole disk.")
    letter_key = ""
    if not recovery:
        stored = read_key_file()
        if stored and stored["uuid"].lower() == volume_uuid.lower():
            letter_key = stored["letter"]
    if not letter_key:
        letter_key = load_letter_key(volume_uuid, recovery=recovery)
    proc = run(
        ["/usr/sbin/diskutil", "apfs", "unlockVolume", target, "-stdinpassphrase"],
        input_text=letter_key + "\n",
        check=False,
    )
    if proc.returncode != 0:
        die((proc.stderr or proc.stdout).strip() or "unlock failed")
    print(proc.stdout.strip() or f"Unlocked {target}")


def compress_copy(source: str, dest: str) -> None:
    src = Path(source)
    dst = Path(dest)
    if not src.exists():
        die(f"Source not found: {source}")
    proc = run(
        ["/usr/bin/ditto", "--hfsCompression", "--noclone", str(src), str(dst)],
        check=False,
    )
    if proc.returncode != 0:
        die(proc.stderr.strip() or "ditto compress-copy failed")
    print(f"Copied with APFS compression: {src} -> {dst}")
    print("Already-compressed files (photos, video, zip) usually will not shrink.")


def self_test() -> None:
    letter = generate_letter_key()
    recovery = generate_recovery_key()
    assert len(letter) == 20 and letter.isalpha(), letter
    assert len(recovery) == 64 and all(c in string.hexdigits for c in recovery), recovery
    reason = forbidden_reason("disk0")
    assert reason, "disk0 should be blocked"
    tmp = "/tmp/LockedDrive.self-test.ldfkey"
    written = keychain_cmd(
        "write-ldfkey",
        tmp,
        "12345678-1234-1234-1234-123456789012",
        "SelfTest",
        input_text=f"{letter}\n{recovery}\n",
    )
    assert written.returncode == 0, written.stderr
    loaded = keychain_cmd("read-ldfkey", tmp)
    assert loaded.returncode == 0, loaded.stderr
    lines = loaded.stdout.splitlines()
    assert lines[2] == letter and lines[3] == recovery, loaded.stdout
    os.remove(tmp)
    print("self-test ok")
    print(f"  sample 20-letter key shape: {letter[:2]}…{letter[-2:]} ({len(letter)} letters)")
    print(f"  sample recovery key length: {len(recovery)} hex chars")
    print("  disk0 (internal SSD) is blocked")


def usage() -> None:
    print(
        """Locked Drive Format

Commands:
  list
  format --disk diskN --name VolumeName --yes-erase-this-disk diskN
  unlock --volume diskNsK
  unlock --volume diskNsK --recovery
  compress-copy SOURCE DEST
  self-test

The internal SSD is never eligible. Extra blocked disks live in local.forbidden.json.
"""
    )


def parse_kv(argv: list[str]) -> tuple[dict[str, str], set[str]]:
    out: dict[str, str] = {}
    flags: set[str] = set()
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in {"--recovery"}:
            flags.add(arg[2:])
            i += 1
            continue
        if arg.startswith("--") and i + 1 < len(argv) and not argv[i + 1].startswith("--"):
            out[arg[2:]] = argv[i + 1]
            i += 2
        else:
            die(f"Unexpected argument: {arg}")
    return out, flags


def main(argv: list[str]) -> None:
    if not argv or argv[0] in {"-h", "--help", "help"}:
        usage()
        return
    cmd = argv[0]
    if cmd == "list":
        list_disks()
        return
    if cmd == "self-test":
        self_test()
        return
    if cmd == "format":
        opts, _flags = parse_kv(argv[1:])
        disk = opts.get("disk") or ""
        name = opts.get("name") or "LockedDrive"
        confirm = opts.get("yes-erase-this-disk") or ""
        if not disk or not confirm:
            die("format needs --disk and --yes-erase-this-disk")
        format_disk(disk, name, confirm)
        return
    if cmd == "unlock":
        opts, flags = parse_kv(argv[1:])
        volume = opts.get("volume") or ""
        if not volume:
            die("unlock needs --volume diskNsK")
        unlock_volume(volume, recovery="recovery" in flags)
        return
    if cmd == "compress-copy":
        if len(argv) != 3:
            die("compress-copy SOURCE DEST")
        compress_copy(argv[1], argv[2])
        return
    die(f"Unknown command: {cmd}")


if __name__ == "__main__":
    main(sys.argv[1:])
