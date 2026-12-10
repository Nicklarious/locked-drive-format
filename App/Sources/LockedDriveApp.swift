import AppKit
import SwiftUI

@main
struct LockedDriveApp: App {
    @StateObject private var model = LockedDriveModel()

    var body: some Scene {
        WindowGroup {
            LockedDriveView()
                .environmentObject(model)
                .onAppear { model.refresh() }
        }
        .windowResizability(.contentSize)
        .defaultSize(width: 560, height: 520)
    }
}

@MainActor
final class LockedDriveModel: ObservableObject {
    private static let readyStatus = "Plug in your Locked Drive, then click Unlock."
    private static let needsSetupStatus = "Set up a Locked Drive first, then this app can open it."

    @Published var status = LockedDriveModel.readyStatus
    @Published var record: LDFKeyRecord?
    @Published var volume: LockedVolume?
    @Published var mountPoint = ""
    @Published var busy = false
    @Published var lastCopy = ""
    @Published var eligibleDisks: [FormatCandidate] = []
    @Published var selectedDiskID = ""
    @Published var newVolumeName = DriveFormat.defaultVolumeName
    @Published var showFormatConfirm = false

    var isUnlocked: Bool { !mountPoint.isEmpty }

    func refresh() {
        loadDisks()
        let url = LDFKeyFile.defaultURL
        do {
            let loaded = try LDFKeyFile.read(from: url)
            record = loaded
            if let vol = try? DriveService.volume(uuid: loaded.volumeUUID) {
                volume = vol
                mountPoint = vol.mountPoint
                if vol.locked {
                    status = "Drive “\(loaded.volumeName)” is locked."
                } else if !vol.mountPoint.isEmpty {
                    status = "Drive “\(loaded.volumeName)” is open."
                } else {
                    status = "Drive “\(loaded.volumeName)” is attached."
                }
            } else {
                volume = nil
                mountPoint = ""
                status = Self.readyStatus
            }
        } catch {
            record = nil
            volume = nil
            mountPoint = ""
            status = Self.needsSetupStatus
        }
    }

    func unlock() {
        guard let record else { return }
        busy = true
        status = "Unlocking…"
        Task {
            do {
                let vol = try DriveService.volume(uuid: record.volumeUUID)
                let mount = try DriveService.unlock(volume: vol, letterKey: record.letterKey)
                volume = try DriveService.volume(uuid: record.volumeUUID)
                mountPoint = mount
                status = "Drive “\(record.volumeName)” is open."
            } catch {
                status = error.localizedDescription
            }
            busy = false
        }
    }

    func lock() {
        guard let volume else { return }
        busy = true
        Task {
            do {
                try DriveService.lock(volume: volume)
                mountPoint = ""
                status = "Locked again."
                refresh()
            } catch {
                status = error.localizedDescription
            }
            busy = false
        }
    }

    func putFilesOnDrive() {
        guard isUnlocked else { return }
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = true
        panel.title = "Choose files to put on the drive"
        guard panel.runModal() == .OK else { return }
        busy = true
        let urls = panel.urls
        let mount = mountPoint
        Task {
            do {
                try DriveService.copyIn(from: urls, toMount: mount)
                lastCopy = "Copied \(urls.count) item(s) onto the drive."
                status = lastCopy
            } catch {
                status = error.localizedDescription
            }
            busy = false
        }
    }

    func takeFilesOffDrive() {
        guard isUnlocked else { return }
        let pick = NSOpenPanel()
        pick.canChooseFiles = true
        pick.canChooseDirectories = true
        pick.allowsMultipleSelection = true
        pick.directoryURL = URL(fileURLWithPath: mountPoint, isDirectory: true)
        pick.title = "Choose files on the drive to take off"
        guard pick.runModal() == .OK else { return }
        let dest = NSOpenPanel()
        dest.canChooseFiles = false
        dest.canChooseDirectories = true
        dest.allowsMultipleSelection = false
        dest.canCreateDirectories = true
        dest.prompt = "Save here"
        dest.title = "Choose a folder on this Mac"
        dest.directoryURL = FileManager.default.urls(for: .desktopDirectory, in: .userDomainMask).first
        guard dest.runModal() == .OK, let folder = dest.url else { return }
        busy = true
        let urls = pick.urls
        Task {
            do {
                try DriveService.copyOut(from: urls, toFolder: folder)
                lastCopy = "Copied \(urls.count) item(s) off the drive."
                status = lastCopy
            } catch {
                status = error.localizedDescription
            }
            busy = false
        }
    }

    func loadDisks() {
        Task {
            let disks = (try? await Task.detached {
                try DriveFormat.eligibleDisks()
            }.value) ?? []
            eligibleDisks = disks
            if !disks.contains(where: { $0.id == selectedDiskID }) {
                selectedDiskID = disks.first?.id ?? ""
            }
        }
    }

    var selectedDisk: FormatCandidate? {
        eligibleDisks.first(where: { $0.id == selectedDiskID })
    }

    func formatSelected() {
        guard let disk = selectedDisk else { return }
        let name = newVolumeName
        let candidate = disk
        busy = true
        status = "Formatting…"
        Task {
            do {
                let made = try await Task.detached {
                    try DriveFormat.format(candidate: candidate, name: name)
                }.value
                record = made
                refresh()
                if status == Self.needsSetupStatus || status == Self.readyStatus {
                    status = "Drive “\(made.volumeName)” is ready."
                }
            } catch {
                status = error.localizedDescription
            }
            busy = false
        }
    }
}

struct LockedDriveView: View {
    @EnvironmentObject var model: LockedDriveModel

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Locked Drive")
                .font(.title2.weight(.semibold))
            Text(model.status)
                .font(.body)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("Unlock") { model.unlock() }
                    .disabled(model.busy || model.record == nil || model.isUnlocked)
                Button("Lock") { model.lock() }
                    .disabled(model.busy || !model.isUnlocked)
                Button("Refresh") { model.refresh() }
                    .disabled(model.busy)
            }
            Divider()
            Text("Make a Locked Drive")
                .font(.headline)
            if model.eligibleDisks.isEmpty {
                Text("Plug in a spare USB drive.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(model.eligibleDisks) { disk in
                        diskRow(disk)
                    }
                }
                TextField("Name", text: $model.newVolumeName)
                    .textFieldStyle(.roundedBorder)
                Button("Format as Locked Drive") { model.showFormatConfirm = true }
                    .disabled(model.busy || model.selectedDiskID.isEmpty)
            }
            Divider()
            Text("Files in and out")
                .font(.headline)
            HStack {
                Button("Put files on drive") { model.putFilesOnDrive() }
                    .disabled(model.busy || !model.isUnlocked)
                Button("Take files off drive") { model.takeFilesOffDrive() }
                    .disabled(model.busy || !model.isUnlocked)
            }
            if !model.lastCopy.isEmpty {
                Text(model.lastCopy)
                    .font(.caption)
            }
        }
        .padding(20)
        .frame(minWidth: 520, minHeight: 480)
        .alert("Erase this drive?", isPresented: $model.showFormatConfirm) {
            Button("Erase and format", role: .destructive) { model.formatSelected() }
            Button("Cancel", role: .cancel) {}
        } message: {
            if let disk = model.selectedDisk {
                Text("Everything on \(disk.id) (\(disk.sizeLabel)) will be deleted, then it becomes a Locked Drive.")
            } else {
                Text("Pick a drive first.")
            }
        }
    }

    private func diskRow(_ disk: FormatCandidate) -> some View {
        let selected = model.selectedDiskID == disk.id
        return HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 2) {
                Text(disk.displayName)
                    .font(.body.weight(selected ? .semibold : .regular))
                Text(disk.sizeLabel)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if selected {
                Text("Selected")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 8)
        .padding(.horizontal, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 6)
                .fill(selected ? Color.accentColor.opacity(0.15) : Color.clear)
        )
        .contentShape(Rectangle())
        .onTapGesture { model.selectedDiskID = disk.id }
    }
}
