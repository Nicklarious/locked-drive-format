import Foundation

struct LockedVolume: Identifiable, Equatable {
    let id: String
    let name: String
    let uuid: UUID
    let locked: Bool
    let mountPoint: String
}

enum DriveServiceError: Error, LocalizedError {
    case diskutil(String)
    case noVolume(UUID)
    case forbidden(String)
    case notMounted

    var errorDescription: String? {
        switch self {
        case .diskutil(let text): return text
        case .noVolume(let uuid): return "No APFS volume \(uuid.uuidString) is attached"
        case .forbidden(let name): return "\(name) is not a Locked Drive volume"
        case .notMounted: return "The drive is not unlocked yet"
        }
    }
}

enum DriveService {
    static var forbiddenNames: Set<String> { LocalProtect.forbiddenNames }

    static func listAPFSVolumes() throws -> [LockedVolume] {
        let data = try runDiskutil(["apfs", "list", "-plist"])
        guard let plist = try PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
              let containers = plist["Containers"] as? [[String: Any]]
        else {
            return []
        }
        var volumes: [LockedVolume] = []
        for container in containers {
            for vol in container["Volumes"] as? [[String: Any]] ?? [] {
                let name = vol["Name"] as? String ?? ""
                let ident = vol["DeviceIdentifier"] as? String ?? ""
                let uuidString = vol["APFSVolumeUUID"] as? String ?? ""
                guard let uuid = UUID(uuidString: uuidString), !ident.isEmpty else { continue }
                if forbiddenNames.contains(name.lowercased()) { continue }
                let locked = vol["Locked"] as? Bool ?? false
                let mount = mountPoint(for: ident)
                volumes.append(LockedVolume(id: ident, name: name, uuid: uuid, locked: locked, mountPoint: mount))
            }
        }
        return volumes
    }

    static func volume(uuid: UUID) throws -> LockedVolume {
        if let match = try listAPFSVolumes().first(where: { $0.uuid == uuid }) {
            return match
        }
        throw DriveServiceError.noVolume(uuid)
    }

    static func unlock(volume: LockedVolume, letterKey: String) throws -> String {
        if forbiddenNames.contains(volume.name.lowercased()) {
            throw DriveServiceError.forbidden(volume.name)
        }
        if !volume.locked, !volume.mountPoint.isEmpty {
            return volume.mountPoint
        }
        let output = try runDiskutil(
            ["apfs", "unlockVolume", volume.id, "-stdinpassphrase"],
            stdin: letterKey + "\n"
        )
        let mount = mountPoint(for: volume.id)
        if mount.isEmpty {
            let text = String(data: output, encoding: .utf8) ?? ""
            throw DriveServiceError.diskutil(text.isEmpty ? "Unlock did not mount the volume" : text)
        }
        return mount
    }

    static func lock(volume: LockedVolume) throws {
        _ = try runDiskutil(["apfs", "lockVolume", volume.id])
    }

    static func copyIn(from sources: [URL], toMount mount: String) throws {
        let destRoot = URL(fileURLWithPath: mount, isDirectory: true)
        for source in sources {
            let dest = destRoot.appendingPathComponent(source.lastPathComponent)
            try runDitto(from: source, to: dest, compress: true)
        }
    }

    static func copyOut(from sources: [URL], toFolder destFolder: URL) throws {
        try FileManager.default.createDirectory(at: destFolder, withIntermediateDirectories: true)
        for source in sources {
            let dest = destFolder.appendingPathComponent(source.lastPathComponent)
            try runDitto(from: source, to: dest, compress: false)
        }
    }

    static func mountPoint(for ident: String) -> String {
        guard let data = try? runDiskutil(["info", "-plist", ident]),
              let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any]
        else {
            return ""
        }
        return plist["MountPoint"] as? String ?? ""
    }

    static func runDiskutil(_ args: [String], stdin: String? = nil) throws -> Data {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/sbin/diskutil")
        proc.arguments = args
        let out = Pipe()
        let err = Pipe()
        proc.standardOutput = out
        proc.standardError = err
        if let stdin {
            let pipe = Pipe()
            proc.standardInput = pipe
            try proc.run()
            pipe.fileHandleForWriting.write(Data(stdin.utf8))
            try pipe.fileHandleForWriting.close()
        } else {
            proc.standardInput = FileHandle.nullDevice
            try proc.run()
        }
        proc.waitUntilExit()
        let errData = err.fileHandleForReading.readDataToEndOfFile()
        let outData = out.fileHandleForReading.readDataToEndOfFile()
        if proc.terminationStatus != 0 {
            let text = String(data: errData.isEmpty ? outData : errData, encoding: .utf8) ?? "diskutil failed"
            throw DriveServiceError.diskutil(text.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        return outData
    }

    private static func runDitto(from: URL, to: URL, compress: Bool) throws {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/ditto")
        var args = ["--noclone"]
        if compress {
            args.insert("--hfsCompression", at: 0)
        }
        args.append(contentsOf: [from.path, to.path])
        proc.arguments = args
        let err = Pipe()
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = err
        try proc.run()
        proc.waitUntilExit()
        if proc.terminationStatus != 0 {
            let text = String(data: err.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? "ditto failed"
            throw DriveServiceError.diskutil(text.trimmingCharacters(in: .whitespacesAndNewlines))
        }
    }
}
