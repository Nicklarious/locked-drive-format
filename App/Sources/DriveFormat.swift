import CryptoKit
import Darwin
import Foundation
import Security

struct FormatCandidate: Identifiable, Equatable, Hashable, Sendable {
    let id: String
    let size: Int64
    let names: String

    var sizeLabel: String {
        String(format: "%.1f GB", Double(size) / 1_000_000_000)
    }

    var displayName: String {
        let parts = names.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        return parts.first ?? id
    }
}

enum DriveFormat {
    static var defaultVolumeName: String { LocalProtect.defaultVolumeName }
    private static var forbiddenNames: Set<String> { LocalProtect.forbiddenNames }
    private static var forbiddenSerials: Set<String> { LocalProtect.forbiddenSerials }
    private static var forbiddenUSB: Set<String> { LocalProtect.forbiddenUSB }
    private static var passportFragments: [String] { LocalProtect.forbiddenNameFragments }

    static func eligibleDisks() throws -> [FormatCandidate] {
        if let err = LocalProtect.loadError {
            throw DriveServiceError.diskutil(err)
        }
        let data = try DriveService.runDiskutil(["list", "-plist"])
        guard let plist = try PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
              let disks = plist["AllDisksAndPartitions"] as? [[String: Any]]
        else {
            return []
        }
        let apfs = (try? apfsListPlist()) ?? [:]
        var out: [FormatCandidate] = []
        for disk in disks {
            let ident = disk["DeviceIdentifier"] as? String ?? ""
            guard isWholeDiskID(ident) else { continue }
            let info = (try? diskInfo(ident)) ?? [:]
            guard boolVal(info, "WholeDisk") else { continue }
            guard isExternalUSB(info) else { continue }
            let names = volumeNames(on: ident, listing: disk, apfs: apfs)
            if names.contains(where: { name in
                let lower = name.lowercased()
                return forbiddenNames.contains(lower)
                    || passportFragments.contains(where: { lower.contains($0) })
            }) {
                continue
            }
            let size = int64Size(info) ?? int64Size(disk) ?? 0
            out.append(FormatCandidate(id: ident, size: size, names: names.joined(separator: ", ")))
        }
        return out
    }

    static func format(candidate: FormatCandidate, name: String) throws -> LDFKeyRecord {
        if let err = LocalProtect.loadError {
            throw DriveServiceError.diskutil(err)
        }
        let disk = candidate.id
        let volumeName = name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? defaultVolumeName : name
        let info = try diskInfo(disk)
        guard boolVal(info, "WholeDisk") else {
            throw DriveServiceError.diskutil("Pick a whole disk such as disk8")
        }
        guard isExternalUSB(info) else {
            throw DriveServiceError.diskutil("Pick a USB drive")
        }
        guard int64Size(info) == candidate.size else {
            throw DriveServiceError.diskutil("Drive changed, refresh and pick again")
        }
        if let reason = forbiddenReason(disk, info: info, usb: usbDevices(), apfs: (try? apfsListPlist()) ?? [:]) {
            throw DriveServiceError.forbidden(reason)
        }

        let letter = randomLetterKey()
        let recovery = randomRecoveryHex()

        _ = try runMaybeAdmin(["eraseDisk", "APFS", volumeName, "GPT", disk])
        let (volumeID, uuid) = try apfsVolume(on: disk)
        let record = LDFKeyRecord(
            volumeUUID: uuid,
            volumeName: volumeName,
            letterKey: letter,
            recoveryKeyHex: recovery
        )
        try backupExistingKeyFile()
        try LDFKeyFile.write(record, to: LDFKeyFile.defaultURL)
        _ = try runMaybeAdmin(
            ["apfs", "encryptVolume", volumeID, "-user", "disk", "-stdinpassphrase"],
            stdin: letter + "\n"
        )

        if let mount = optionalMount(volumeID), !mount.isEmpty {
            writeMarker(mount: mount, record: record)
        }
        return record
    }

    private static func isWholeDiskID(_ ident: String) -> Bool {
        guard ident.hasPrefix("disk") else { return false }
        return ident.dropFirst(4).allSatisfy(\.isNumber)
    }

    private static func diskInfo(_ ident: String) throws -> [String: Any] {
        let data = try DriveService.runDiskutil(["info", "-plist", ident])
        return (try PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any]) ?? [:]
    }

    private static func isInternal(_ info: [String: Any]) -> Bool {
        if info["Internal"] as? Bool == true { return true }
        let protocolName = (info["BusProtocol"] as? String ?? info["Protocol"] as? String ?? "").lowercased()
        if protocolName.contains("apple fabric") { return true }
        return (info["DeviceLocation"] as? String ?? "").lowercased() == "internal"
    }

    private static func boolVal(_ info: [String: Any], _ key: String) -> Bool {
        if let value = info[key] as? Bool { return value }
        if let value = info[key] as? NSNumber { return value.boolValue }
        return false
    }

    private static func isExternalUSB(_ info: [String: Any]) -> Bool {
        if boolVal(info, "Internal") { return false }
        if (info["VirtualOrPhysical"] as? String) == "Virtual" { return false }
        let proto = (info["BusProtocol"] as? String ?? "").uppercased()
        let removable = boolVal(info, "RemovableMediaOrExternalDevice") || boolVal(info, "Removable")
        return proto == "USB" || removable
    }

    private static func int64Size(_ info: [String: Any]) -> Int64? {
        if let number = info["TotalSize"] as? NSNumber { return number.int64Value }
        if let number = info["Size"] as? NSNumber { return number.int64Value }
        return nil
    }

    private static func apfsListPlist() throws -> [String: Any] {
        let data = try DriveService.runDiskutil(["apfs", "list", "-plist"])
        return (try PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any]) ?? [:]
    }

    private static func backupExistingKeyFile() throws {
        let url = LDFKeyFile.defaultURL
        guard FileManager.default.fileExists(atPath: url.path) else { return }
        let stamp = Int(Date().timeIntervalSince1970)
        let backup = url.deletingPathExtension().appendingPathExtension("\(stamp).\(url.pathExtension)")
        try FileManager.default.moveItem(at: url, to: backup)
    }

    private static func volumeNames(on whole: String, listing: [String: Any], apfs: [String: Any]) -> [String] {
        var names: [String] = []
        collectNames(listing, into: &names)
        if let containers = apfs["Containers"] as? [[String: Any]] {
            for container in containers {
                let stores = container["PhysicalStores"] as? [[String: Any]] ?? []
                let storeIDs = stores.compactMap { $0["DeviceIdentifier"] as? String }
                let cref = container["ContainerReference"] as? String ?? ""
                let onThis = cref == whole || storeIDs.contains { $0 == whole || $0.hasPrefix(whole + "s") }
                guard onThis else { continue }
                for vol in container["Volumes"] as? [[String: Any]] ?? [] {
                    if let name = vol["Name"] as? String { names.append(name) }
                }
            }
        }
        var seen = Set<String>()
        return names.filter { seen.insert($0.lowercased()).inserted }
    }

    private static func collectNames(_ node: [String: Any], into names: inout [String]) {
        if let name = (node["VolumeName"] as? String) ?? (node["Name"] as? String), !name.isEmpty {
            names.append(name)
        }
        for part in node["Partitions"] as? [[String: Any]] ?? [] {
            collectNames(part, into: &names)
        }
        for apfs in node["APFSVolumes"] as? [[String: Any]] ?? [] {
            collectNames(apfs, into: &names)
        }
    }

    private static func forbiddenReason(_ ident: String, info: [String: Any], usb: [USBDev], apfs: [String: Any]) -> String? {
        var identifier = ident
        var info = info
        if info["WholeDisk"] as? Bool != true {
            identifier = info["ParentWholeDisk"] as? String ?? ident
            info = (try? diskInfo(identifier)) ?? info
        }
        if isInternal(info) || identifier == "disk0" {
            return identifier
        }
        let names = volumeNames(on: identifier, listing: (try? listPlist(identifier)) ?? [:], apfs: apfs)
        for name in names {
            let lower = name.lowercased()
            if forbiddenNames.contains(lower) { return name }
            if passportFragments.contains(where: { lower.contains($0) }) { return name }
        }
        let media = (info["IORegistryEntryName"] as? String) ?? (info["MediaName"] as? String) ?? ""
        if passportFragments.contains(where: { media.lowercased().contains($0) }) {
            return identifier
        }
        let (serial, vendor, product) = usbIdentity(mediaName: media, devices: usb)
        if forbiddenSerials.contains(serial.uppercased()) || forbiddenUSB.contains("\(vendor):\(product)") {
            return identifier
        }
        if vendor == "1058" && serial.isEmpty {
            return identifier
        }
        let wdPlugged = usb.contains {
            forbiddenSerials.contains($0.serial.uppercased()) || forbiddenUSB.contains("\($0.vendor):\($0.product)")
        }
        if wdPlugged && serial.isEmpty {
            return identifier
        }
        return nil
    }

    private static func listPlist(_ whole: String) throws -> [String: Any] {
        let data = try DriveService.runDiskutil(["list", "-plist", whole])
        let plist = try PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any]
        let disks = plist?["AllDisksAndPartitions"] as? [[String: Any]]
        return disks?.first ?? [:]
    }

    private struct USBDev {
        var name: String
        var serial: String
        var vendor: String
        var product: String
    }

    private static func usbDevices() -> [USBDev] {
        let data = runCapture(
            path: "/usr/sbin/system_profiler",
            arguments: ["SPUSBHostDataType", "SPUSBDataType", "-json"],
            seconds: 8
        )
        guard let json = try? JSONSerialization.jsonObject(with: data) else { return [] }
        var devices: [USBDev] = []
        walkUSB(json, into: &devices)
        return devices
    }

    private static func walkUSB(_ obj: Any, into devices: inout [USBDev]) {
        if let dict = obj as? [String: Any] {
            let serial = stringValue(dict, keys: ["USBDeviceKeySerialNumber", "serial_num", "serial_number"])
            let vendor = hexID(stringValue(dict, keys: ["USBDeviceKeyVendorID", "vendor_id"]))
            let product = hexID(stringValue(dict, keys: ["USBDeviceKeyProductID", "product_id"]))
            let name = stringValue(dict, keys: ["_name", "name"])
            if !vendor.isEmpty || !serial.isEmpty || !product.isEmpty {
                devices.append(USBDev(name: name, serial: serial, vendor: vendor, product: product))
            }
            for value in dict.values {
                walkUSB(value, into: &devices)
            }
        } else if let list = obj as? [Any] {
            for item in list {
                walkUSB(item, into: &devices)
            }
        }
    }

    private static func stringValue(_ dict: [String: Any], keys: [String]) -> String {
        for key in keys {
            if let value = dict[key] {
                return String(describing: value)
            }
        }
        return ""
    }

    private static func hexID(_ raw: String) -> String {
        raw.split(whereSeparator: \.isWhitespace).first.map { String($0).lowercased().replacingOccurrences(of: "0x", with: "") } ?? ""
    }

    private static func usbIdentity(mediaName: String, devices: [USBDev]) -> (String, String, String) {
        let media = mediaName.lowercased()
        guard !media.isEmpty else { return ("", "", "") }
        for device in devices {
            let name = device.name.lowercased()
            if !name.isEmpty, media.contains(name) || name.contains(media) {
                return (device.serial, device.vendor, device.product)
            }
        }
        return ("", "", "")
    }

    private static func runCapture(path: String, arguments: [String], seconds: TimeInterval) -> Data {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: path)
        proc.arguments = arguments
        let out = Pipe()
        proc.standardOutput = out
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
        } catch {
            return Data()
        }
        let captured = CaptureBox()
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            captured.bytes = out.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        if group.wait(timeout: .now() + seconds) != .success {
            proc.terminate()
            if group.wait(timeout: .now() + 1) != .success, proc.isRunning {
                kill(proc.processIdentifier, SIGKILL)
            }
            return Data()
        }
        proc.waitUntilExit()
        return captured.bytes
    }

    private final class CaptureBox: @unchecked Sendable {
        var bytes = Data()
    }

    private static func apfsVolume(on whole: String) throws -> (String, UUID) {
        if let found = try volumeFromList(whole) {
            return found
        }
        let data = try DriveService.runDiskutil(["apfs", "list", "-plist"])
        guard let plist = try PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
              let containers = plist["Containers"] as? [[String: Any]]
        else {
            throw DriveServiceError.diskutil("Could not find the new volume")
        }
        for container in containers {
            let stores = container["PhysicalStores"] as? [[String: Any]] ?? []
            let matches = stores.contains { store in
                let ident = store["DeviceIdentifier"] as? String ?? ""
                return ident == whole || ident.hasPrefix(whole + "s")
            }
            guard matches else { continue }
            if let vol = (container["Volumes"] as? [[String: Any]])?.first,
               let ident = vol["DeviceIdentifier"] as? String,
               let uuid = UUID(uuidString: vol["APFSVolumeUUID"] as? String ?? "")
            {
                return (ident, uuid)
            }
        }
        throw DriveServiceError.diskutil("Could not find the new volume")
    }

    private static func volumeFromList(_ whole: String) throws -> (String, UUID)? {
        let listing = try listPlist(whole)
        var found: (String, UUID)?
        func walk(_ node: [String: Any]) {
            for apfs in node["APFSVolumes"] as? [[String: Any]] ?? [] {
                if let ident = apfs["DeviceIdentifier"] as? String {
                    let uuidString = apfs["VolumeUUID"] as? String ?? apfs["DiskUUID"] as? String ?? ""
                    if let uuid = UUID(uuidString: uuidString) {
                        found = (ident, uuid)
                    }
                }
            }
            for part in node["Partitions"] as? [[String: Any]] ?? [] {
                walk(part)
            }
        }
        walk(listing)
        if found == nil, let ident = listing["DeviceIdentifier"] as? String, ident != whole {
            if let uuidString = listing["VolumeUUID"] as? String, let uuid = UUID(uuidString: uuidString) {
                found = (ident, uuid)
            }
        }
        return found
    }

    private static func optionalMount(_ ident: String) -> String? {
        DriveService.mountPoint(for: ident)
    }

    private static func writeMarker(mount: String, record: LDFKeyRecord) {
        let payload: [String: Any] = [
            "format": "LockedDriveFormat",
            "version": 1,
            "volumeName": record.volumeName,
            "volumeUUID": record.volumeUUID.uuidString,
            "keysOnThisMac": true,
            "keysOnThisDrive": false,
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted]) else { return }
        let url = URL(fileURLWithPath: mount).appendingPathComponent(".LockedDriveFormat.json")
        try? data.write(to: url)
    }

    private static func randomLetterKey() -> String {
        let alphabet = Array("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
        var out = ""
        out.reserveCapacity(20)
        for _ in 0..<20 {
            var byte: UInt8 = 0
            _ = SecRandomCopyBytes(kSecRandomDefault, 1, &byte)
            out.append(alphabet[Int(byte) % alphabet.count])
        }
        return out
    }

    private static func randomRecoveryHex() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, 32, &bytes)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    private static func runMaybeAdmin(_ args: [String], stdin: String? = nil) throws -> Data {
        do {
            return try DriveService.runDiskutil(args, stdin: stdin)
        } catch {
            return try runAdminDiskutil(args, stdin: stdin)
        }
    }

    private static func runAdminDiskutil(_ args: [String], stdin: String? = nil) throws -> Data {
        func shQuote(_ value: String) -> String {
            "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
        }
        var command = (["/usr/sbin/diskutil"] + args).map(shQuote).joined(separator: " ")
        if let stdin {
            command = "printf '%s\\n' \(shQuote(stdin.trimmingCharacters(in: .newlines))) | " + command
        }
        let apple = command
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let script = "do shell script \"\(apple)\" with administrator privileges"
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        proc.arguments = ["-e", script]
        let out = Pipe()
        let err = Pipe()
        proc.standardOutput = out
        proc.standardError = err
        try proc.run()
        proc.waitUntilExit()
        let errData = err.fileHandleForReading.readDataToEndOfFile()
        let outData = out.fileHandleForReading.readDataToEndOfFile()
        if proc.terminationStatus != 0 {
            let text = String(data: errData.isEmpty ? outData : errData, encoding: .utf8) ?? "Could not format the drive"
            throw DriveServiceError.diskutil(text.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        return outData
    }
}
