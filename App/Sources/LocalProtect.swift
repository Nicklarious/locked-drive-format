import Foundation

enum LocalProtect {
    static let baseNames: Set<String> = [
        "macintosh hd",
        "macintosh hd - data",
    ]

    private struct File: Decodable {
        var defaultVolumeName: String?
        var forbiddenNames: [String]?
        var forbiddenSerials: [String]?
        var forbiddenUSB: [String]?
        var forbiddenNameFragments: [String]?
    }

    private static let state: (File, String?) = {
        let url = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("LockedDriveFormat/local.forbidden.json")
        guard let url else { return (File(), nil) }
        guard FileManager.default.fileExists(atPath: url.path) else { return (File(), nil) }
        do {
            let data = try Data(contentsOf: url)
            return (try JSONDecoder().decode(File.self, from: data), nil)
        } catch {
            return (File(), "local.forbidden.json is invalid: \(error.localizedDescription)")
        }
    }()

    static var loadError: String? { state.1 }
    private static var parsed: File { state.0 }

    static var defaultVolumeName: String {
        let name = parsed.defaultVolumeName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return name.isEmpty ? "LockedDrive" : name
    }

    static var forbiddenNames: Set<String> {
        var names = baseNames
        for name in parsed.forbiddenNames ?? [] {
            names.insert(name.lowercased())
        }
        return names
    }

    static var forbiddenSerials: Set<String> {
        Set((parsed.forbiddenSerials ?? []).map { $0.uppercased() })
    }

    static var forbiddenUSB: Set<String> {
        Set(
            (parsed.forbiddenUSB ?? []).map {
                $0.lowercased().replacingOccurrences(of: "0x", with: "")
            }.filter { $0.contains(":") }
        )
    }

    static var forbiddenNameFragments: [String] {
        (parsed.forbiddenNameFragments ?? []).map { $0.lowercased() }.filter { !$0.isEmpty }
    }
}
