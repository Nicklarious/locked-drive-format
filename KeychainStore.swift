import CryptoKit
import Foundation
import Security

private let usage = """
Usage:
  keychain-store put <service> <account>          # password on stdin
  keychain-store get <service> <account>
  keychain-store delete <service> <account>
  keychain-store wrap-put <service> <account>     # stdin: recovery_hex then letter key
  keychain-store unwrap <service> <account>       # stdin: recovery_hex; prints letter key
  keychain-store write-ldfkey <path> <uuid> <name>  # stdin: letter then recovery hex
  keychain-store read-ldfkey <path>                 # prints uuid, name, letter, recovery
"""

private func fail(_ message: String, code: Int32 = 1) -> Never {
    FileHandle.standardError.write(Data("\(message)\n".utf8))
    exit(code)
}

private func readStdin() -> String {
    let data = FileHandle.standardInput.readDataToEndOfFile()
    return String(data: data, encoding: .utf8) ?? ""
}

private func query(service: String, account: String) -> [String: Any] {
    [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
    ]
}

private func put(service: String, account: String, password: String) {
    guard let data = password.data(using: .utf8) else {
        fail("Password is not valid UTF-8")
    }
    let base = query(service: service, account: account)
    SecItemDelete(base as CFDictionary)
    var add = base
    add[kSecValueData as String] = data
    add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    add[kSecAttrLabel as String] = "Locked Drive Format"
    let status = SecItemAdd(add as CFDictionary, nil)
    guard status == errSecSuccess else {
        fail("Keychain put failed: \(status)")
    }
}

private func get(service: String, account: String) -> String {
    var q = query(service: service, account: account)
    q[kSecReturnData as String] = true
    q[kSecMatchLimit as String] = kSecMatchLimitOne
    var item: CFTypeRef?
    let status = SecItemCopyMatching(q as CFDictionary, &item)
    if status == errSecItemNotFound {
        fail("Keychain item not found", code: 2)
    }
    guard status == errSecSuccess, let data = item as? Data, let text = String(data: data, encoding: .utf8) else {
        fail("Keychain get failed: \(status)")
    }
    return text
}

private func delete(service: String, account: String) {
    let status = SecItemDelete(query(service: service, account: account) as CFDictionary)
    if status != errSecSuccess && status != errSecItemNotFound {
        fail("Keychain delete failed: \(status)")
    }
}

private func recoveryKey(_ hex: String) -> SymmetricKey {
    let clean = hex.trimmingCharacters(in: .whitespacesAndNewlines)
    guard clean.count == 64, let data = Data(hexString: clean) else {
        fail("Recovery key must be 64 hex characters")
    }
    return SymmetricKey(data: data)
}

private func wrapPut(service: String, account: String, recoveryHex: String, letter: String) {
    do {
        let sealed = try AES.GCM.seal(Data(letter.utf8), using: recoveryKey(recoveryHex))
        guard let combined = sealed.combined else {
            fail("AES-GCM wrap produced no combined box")
        }
        put(service: service, account: account, password: combined.base64EncodedString())
    } catch {
        fail("AES-GCM wrap failed: \(error)")
    }
}

private func unwrap(service: String, account: String, recoveryHex: String) -> String {
    let blob = get(service: service, account: account).trimmingCharacters(in: .whitespacesAndNewlines)
    guard let data = Data(base64Encoded: blob) else {
        fail("Wrapped letter key is not valid base64")
    }
    do {
        let box = try AES.GCM.SealedBox(combined: data)
        let plain = try AES.GCM.open(box, using: recoveryKey(recoveryHex))
        guard let letter = String(data: plain, encoding: .utf8) else {
            fail("Unwrapped letter key is not UTF-8")
        }
        return letter
    } catch {
        fail("AES-GCM unwrap failed")
    }
}

private extension Data {
    init?(hexString: String) {
        let chars = Array(hexString.utf8)
        guard chars.count.isMultiple(of: 2) else { return nil }
        var bytes = [UInt8]()
        bytes.reserveCapacity(chars.count / 2)
        var index = chars.startIndex
        while index < chars.endIndex {
            let high = chars[index]
            let low = chars[chars.index(after: index)]
            guard let h = Data.hexValue(high), let l = Data.hexValue(low) else { return nil }
            bytes.append(h << 4 | l)
            index = chars.index(index, offsetBy: 2)
        }
        self.init(bytes)
    }

    static func hexValue(_ ascii: UInt8) -> UInt8? {
        switch ascii {
        case 48...57: return ascii - 48
        case 97...102: return ascii - 87
        case 65...70: return ascii - 55
        default: return nil
        }
    }
}

@main
enum KeychainStoreCLI {
    static func main() {
        let args = CommandLine.arguments
        guard args.count >= 2 else {
            fail(usage)
        }
        switch args[1] {
case "put":
    guard args.count == 4 else { fail(usage) }
    put(service: args[2], account: args[3], password: readStdin().trimmingCharacters(in: .whitespacesAndNewlines))
case "get":
    guard args.count == 4 else { fail(usage) }
    FileHandle.standardOutput.write(Data(get(service: args[2], account: args[3]).utf8))
case "delete":
    guard args.count == 4 else { fail(usage) }
    delete(service: args[2], account: args[3])
case "wrap-put":
    guard args.count == 4 else { fail(usage) }
    let lines = readStdin().split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
    guard lines.count >= 2 else { fail("wrap-put needs recovery hex then letter key on stdin") }
    wrapPut(service: args[2], account: args[3], recoveryHex: lines[0], letter: lines[1])
case "unwrap":
    guard args.count == 4 else { fail(usage) }
    let letter = unwrap(service: args[2], account: args[3], recoveryHex: readStdin())
    FileHandle.standardOutput.write(Data(letter.utf8))
case "write-ldfkey":
    guard args.count == 5 else { fail(usage) }
    let lines = readStdin().split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
    guard lines.count >= 2, let uuid = UUID(uuidString: args[3]) else {
        fail("write-ldfkey needs a UUID and stdin: letter then recovery hex")
    }
    do {
        try LDFKeyFile.write(
            LDFKeyRecord(volumeUUID: uuid, volumeName: args[4], letterKey: lines[0], recoveryKeyHex: lines[1]),
            to: URL(fileURLWithPath: args[2])
        )
    } catch {
        fail("write-ldfkey failed: \(error)")
    }
case "read-ldfkey":
    guard args.count == 3 else { fail(usage) }
    do {
        let record = try LDFKeyFile.read(from: URL(fileURLWithPath: args[2]))
        let text = "\(record.volumeUUID.uuidString)\n\(record.volumeName)\n\(record.letterKey)\n\(record.recoveryKeyHex)\n"
        FileHandle.standardOutput.write(Data(text.utf8))
    } catch {
        fail("read-ldfkey failed: \(error)")
    }
        default:
            fail(usage)
        }
    }
}
