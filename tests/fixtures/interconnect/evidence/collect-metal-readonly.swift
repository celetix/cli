import Foundation
import Metal
let rows: [[String: Any]] = MTLCopyAllDevices().map { d in
    ["name": d.name, "registryId": String(d.registryID), "hasUnifiedMemory": d.hasUnifiedMemory,
     "recommendedMaxWorkingSetSize": String(d.recommendedMaxWorkingSetSize),
     "maxBufferLength": String(d.maxBufferLength), "isRemovable": d.isRemovable]
}
let result: [String: Any] = ["observedAt": String(Int(Date().timeIntervalSince1970)), "api": "Metal.MTLDevice",
                           "physicalMemoryBytes": String(ProcessInfo.processInfo.physicalMemory), "devices": rows]
let data = try JSONSerialization.data(withJSONObject: result, options: [.prettyPrinted, .sortedKeys])
FileHandle.standardOutput.write(data)
