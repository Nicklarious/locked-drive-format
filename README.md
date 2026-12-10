# Locked Drive Format

macOS wrapper around **APFS Encrypted** (AES-XTS). It is not a new filesystem.

A 20-letter volume password and a 256-bit recovery value are stored only on **this Mac**, inside an `LDFK` key file sealed with AES-GCM. The wrap key lives in Keychain (`ThisDeviceOnly`). Copying the USB without that key file does not unlock it.

## What GitHub does not include

- Your `.ldfkey` file
- Keychain secrets
- Built `Locked Drive.app`
- Personal blocked-disk serials

Keep `~/Library/Application Support/LockedDriveFormat/LockedDrive.ldfkey` off GitHub. Never commit it. After a format, the CLI prints the two unlock secrets once so you can copy them offline. Do not paste those lines into GitHub.

## Block disks you never want formatted

Copy `local.forbidden.example.json` to:

`~/Library/Application Support/LockedDriveFormat/local.forbidden.json`

Add volume names or USB serials there. The internal Macintosh HD volumes are always blocked.

## Build the app

```bash
bash App/build.sh
```

That writes `App/build/Locked Drive.app`. Open that, or copy it next to the sources.

## Build the CLI helper

```bash
swiftc -parse-as-library -O -o keychain-store KeychainStore.swift LDFKeyFile.swift
```

Then:

```bash
python3 locked-drive-format.py list
python3 locked-drive-format.py format --disk diskN --name LockedDrive --yes-erase-this-disk diskN
```

Format erases the whole disk you name. Confirm with the same `diskN`.

## Unlock

Open **Locked Drive** and click Unlock, or:

```bash
python3 locked-drive-format.py unlock --volume diskNsK
```
