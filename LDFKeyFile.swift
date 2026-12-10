import CryptoKit
import Foundation
import Security

struct LDFKeyRecord: Equatable, Sendable {
    var volumeUUID: UUID
    var volumeName: String
    var letterKey: String
    var recoveryKeyHex: String
}

enum LDFKeyFileError: Error, LocalizedError {
    case badMagic
    case unsupportedVersion(UInt8)
    case truncated
    case wrapMissing
    case unwrapFailed
    case utf8

    var errorDescription: String? {
        switch self {
        case .badMagic: return "Not a Locked Drive key file"
        case .unsupportedVersion(let v): return "Unsupported key file version \(v)"
        case .truncated: return "Key file is truncated"
        case .wrapMissing: return "This Mac has no wrap key for the key file"
        case .unwrapFailed: return "Could not open the key file"
        case .utf8: return "Key file text was not UTF-8"
        }
    }
}

enum LDFKeyFile {
    static let fileExtension = "ldfkey"
    static let wrapService = "com.nickolas.LockedDriveFormat.ldfkey-wrap"
    static let wrapAccount = "master"
    static let magic = Data([0x4C, 0x44, 0x46, 0x4B]) // LDFK
    static let version: UInt8 = 1

    static var defaultURL: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        return base.appendingPathComponent("LockedDriveFormat/LockedDrive.ldfkey")
    }

    static func write(_ record: LDFKeyRecord, to url: URL) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let key = try masterWrapKey(createIfNeeded: true)
        var nonce = Data(count: 12)
        nonce.withUnsafeMutableBytes { buf in
            _ = SecRandomCopyBytes(kSecRandomDefault, 12, buf.baseAddress!)
        }
        let uuidTuple = record.volumeUUID.uuid
        let uuidBytes: [UInt8] = [
            uuidTuple.0, uuidTuple.1, uuidTuple.2, uuidTuple.3,
            uuidTuple.4, uuidTuple.5, uuidTuple.6, uuidTuple.7,
            uuidTuple.8, uuidTuple.9, uuidTuple.10, uuidTuple.11,
            uuidTuple.12, uuidTuple.13, uuidTuple.14, uuidTuple.15,
        ]
        let nameData = Data(record.volumeName.utf8)
        let payload = Data(record.letterKey.utf8) + Data([0x1E]) + Data(record.recoveryKeyHex.utf8)
        var aad = Data(magic)
        aad.append(version)
        aad.append(contentsOf: uuidBytes)

        let sealed = try AES.GCM.seal(
            payload,
            using: key,
            nonce: AES.GCM.Nonce(data: nonce),
            authenticating: aad
        )
        guard let combined = sealed.combined else {
            throw LDFKeyFileError.unwrapFailed
        }
        // combined is nonce + ciphertext + tag; we also store nonce in the header for the unique layout
        let ciphertextAndTag = combined.dropFirst(12)

        var file = Data()
        file.append(magic)
        file.append(version)
        file.append(0)
        file.append(contentsOf: [0, 0]) // flags BE
        file.append(contentsOf: uuidBytes)
        file.append(nonce)
        file.append(be16(UInt16(nameData.count)))
        file.append(nameData)
        file.append(be32(UInt32(ciphertextAndTag.count)))
        file.append(ciphertextAndTag)
        try file.write(to: url, options: [.atomic])
        try FileManager.default.setAttributes(
            [.posixPermissions: 0o600],
            ofItemAtPath: url.path
        )
    }

    static func read(from url: URL) throws -> LDFKeyRecord {
        let data = try Data(contentsOf: url)
        guard data.count >= 40, data.prefix(4) == magic else {
            throw LDFKeyFileError.badMagic
        }
        let fileVersion = data[4]
        guard fileVersion == version else {
            throw LDFKeyFileError.unsupportedVersion(fileVersion)
        }
        let uuid = UUID(uuid: (
            data[8], data[9], data[10], data[11],
            data[12], data[13], data[14], data[15],
            data[16], data[17], data[18], data[19],
            data[20], data[21], data[22], data[23]
        ))
        let nonce = data.subdata(in: 24..<36)
        let nameLen = Int(fromBE16(data.subdata(in: 36..<38)))
        var offset = 38
        guard data.count >= offset + nameLen + 4 else { throw LDFKeyFileError.truncated }
        let nameData = data.subdata(in: offset..<(offset + nameLen))
        offset += nameLen
        let sealedLen = Int(fromBE32(data.subdata(in: offset..<(offset + 4))))
        offset += 4
        guard data.count >= offset + sealedLen else { throw LDFKeyFileError.truncated }
        let ciphertextAndTag = data.subdata(in: offset..<(offset + sealedLen))
        let combined = nonce + ciphertextAndTag

        var aad = Data(magic)
        aad.append(fileVersion)
        aad.append(data.subdata(in: 8..<24))

        let key = try masterWrapKey(createIfNeeded: false)
        let box = try AES.GCM.SealedBox(combined: combined)
        let plain: Data
        do {
            plain = try AES.GCM.open(box, using: key, authenticating: aad)
        } catch {
            throw LDFKeyFileError.unwrapFailed
        }
        guard let split = plain.firstIndex(of: 0x1E) else { throw LDFKeyFileError.truncated }
        guard let letter = String(data: plain[..<split], encoding: .utf8),
              let recovery = String(data: plain[(plain.index(after: split))...], encoding: .utf8),
              let volumeName = String(data: nameData, encoding: .utf8)
        else {
            throw LDFKeyFileError.utf8
        }
        return LDFKeyRecord(
            volumeUUID: uuid,
            volumeName: volumeName,
            letterKey: letter,
            recoveryKeyHex: recovery
        )
    }

    private static func masterWrapKey(createIfNeeded: Bool) throws -> SymmetricKey {
        if let existing = keychainGet() {
            return SymmetricKey(data: existing)
        }
        if !createIfNeeded {
            throw LDFKeyFileError.wrapMissing
        }
        var bytes = Data(count: 32)
        let status = bytes.withUnsafeMutableBytes { buf in
            SecRandomCopyBytes(kSecRandomDefault, 32, buf.baseAddress!)
        }
        guard status == errSecSuccess else {
            throw LDFKeyFileError.unwrapFailed
        }
        keychainPut(bytes)
        return SymmetricKey(data: bytes)
    }

    private static func keychainQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: wrapService,
            kSecAttrAccount as String: wrapAccount,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
    }

    private static func keychainPut(_ data: Data) {
        var query = keychainQuery()
        SecItemDelete(query as CFDictionary)
        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        query[kSecAttrLabel as String] = "Locked Drive key file wrap"
        _ = SecItemAdd(query as CFDictionary, nil)
    }

    private static func keychainGet() -> Data? {
        var query = keychainQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess else { return nil }
        return item as? Data
    }
}

private func be16(_ value: UInt16) -> Data {
    Data([UInt8(value >> 8), UInt8(value & 0xFF)])
}

private func be32(_ value: UInt32) -> Data {
    Data([
        UInt8((value >> 24) & 0xFF),
        UInt8((value >> 16) & 0xFF),
        UInt8((value >> 8) & 0xFF),
        UInt8(value & 0xFF),
    ])
}

private func fromBE16(_ data: Data) -> UInt16 {
    guard data.count == 2 else { return 0 }
    return UInt16(data[data.startIndex]) << 8 | UInt16(data[data.index(after: data.startIndex)])
}

private func fromBE32(_ data: Data) -> UInt32 {
    guard data.count == 4 else { return 0 }
    var value: UInt32 = 0
    for byte in data {
        value = (value << 8) | UInt32(byte)
    }
    return value
}
