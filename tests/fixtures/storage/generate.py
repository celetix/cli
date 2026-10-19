"""Synthetic storage contract examples, never hardware qualification or offer eligibility."""
import json
from pathlib import Path

ROOT = Path(__file__).parent

def node(name, kind="block", facts=None, size=None):
    return {"name": name, "kind": kind, "capacityBytes": size, "filesystemMounts": [],
            "topology": {"identifiers": [], "aliases": [], "facts": facts or []}}

def edge(a, b, kind, role=None):
    return {"from": a, "to": {"node": b, "identifiers": []}, "relationship": kind,
            "role": role, "range": None}

def fixture(name, nodes, edges):
    return {"id": name, "evidence": "synthetic", "section": {
        "observedAt": "100", "lastSuccessAt": "100", "quality": "complete", "retained": False, "issues": [],
        "lastGood": {"kind": "storageGraph", "data": {"scope": "apiVisible", "devices": nodes,
            "relations": [{"api": "synthetic.contract", "enumeration": "unknown",
                "result": {"quality": "complete", "issues": [], "data": edges}}]}}}}

mount = {"kind": "mount", "mountId": 31, "parentMountId": 20, "readOnly": False,
         "filesystemReadOnly": False, "systemRoot": False, "subtree": False}
cases = [
    fixture("ext4-partition", [node("sda", size="1099511627776"), node("sda1", "partition"),
        node("fs", "filesystem", [{"kind": "filesystem", "filesystem": "ext4"}]), node("mount:31", "mount", [mount])],
        [edge("sda1", "sda", "partitionOf"), edge("fs", "sda1", "filesystemOn"), edge("mount:31", "fs", "mountOf")]),
    fixture("xfs-raid-lvm", [node("sda"), node("sdb"), node("md0", facts=[{"kind": "raid", "level": "raid1", "members": 2}]),
        node("pv", "lvmPhysicalVolume"), node("vg", "lvmVolumeGroup"), node("lv", "lvmLogicalVolume"),
        node("fs", "filesystem", [{"kind": "filesystem", "filesystem": "xfs"}])],
        [edge("md0", "sda", "backedBy"), edge("md0", "sdb", "backedBy"), edge("pv", "md0", "backedBy"),
         edge("pv", "vg", "memberOf"), edge("lv", "vg", "memberOf"), edge("lv", "pv", "backedBy"), edge("fs", "lv", "filesystemOn")]),
    fixture("shared-thin-pool", [node("vg", "lvmVolumeGroup"), node("pool", "lvmLogicalVolume"), node("data", "lvmLogicalVolume"),
        node("meta", "lvmLogicalVolume"), node("a", "lvmLogicalVolume"), node("b", "lvmLogicalVolume")],
        [edge("a", "pool", "allocatesFrom"), edge("b", "pool", "allocatesFrom"), edge("pool", "data", "backedBy", "data"),
         edge("pool", "meta", "backedBy", "metadata"), edge("pool", "vg", "memberOf")]),
    fixture("multipath-and-crypt", [node("sda"), node("sdb"), node("mpath", facts=[{"kind": "deviceMapper", "targets": ["multipath"]}]),
        node("crypt", facts=[{"kind": "deviceMapper", "targets": ["crypt"]}])],
        [edge("mpath", "sda", "backedBy"), edge("mpath", "sdb", "backedBy"), edge("crypt", "mpath", "backedBy")]),
    fixture("zfs-structure-not-enabled-for-offers", [node("disk"), node("pool", "zfsPool", [{"kind": "zfsPool", "guid": "9007199254740993"}]),
        node("vdev", "zfsVdev"), node("root", "zfsDataset"), node("child", "zfsDataset")],
        [edge("pool", "vdev", "backedBy"), edge("vdev", "disk", "backedBy"), edge("root", "pool", "allocatesFrom"),
         edge("child", "pool", "allocatesFrom"), edge("child", "root", "namespaceParent")]),
    fixture("btrfs-representation-only", [node("sda"), node("sdb"), node("fs", "filesystem", [{"kind": "filesystem", "filesystem": "btrfs"}]),
        node("subvolume", "btrfsSubvolume", [{"kind": "btrfsSubvolume", "filesystemUuid": "synthetic", "subvolumeId": "256", "uuid": None}])],
        [edge("fs", "sda", "filesystemOn"), edge("fs", "sdb", "filesystemOn"), edge("subvolume", "fs", "allocatesFrom")]),
]
ROOT.joinpath("cases.json").write_text(json.dumps(cases, indent=2) + "\n")
