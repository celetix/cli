# 20 topology representations

Measured, published, vendor-fixture and synthetic evidence are distinct. Every JSON embeds the production `MachineProfile` and `MachineObservation` types; only the evidence envelope is test-only. No fixture is a deployment authorization.

| # | Case | Evidence | JSON |
|---|---|---|---|
| 01 | Vast: 4×TITAN Xp, visible shared ancestors, unknown port types | liveMeasurement | [JSON](fixtures/01-live-pcie-titan-xp.json) |
| 02 | Archived Vast: A100 pair, NV12 without remote port capture | archivedMeasurement | [JSON](fixtures/02-archived-a100-nv12.json) |
| 03 | Archived Vast: four RTX 3090, two NV4 islands | archivedMeasurement | [JSON](fixtures/03-archived-3090-islands.json) |
| 04 | Published H200: two NV6 four-GPU islands | publishedReport | [JSON](fixtures/04-published-h200-islands.json) |
| 05 | Synthetic: four-way NV6 physical mesh | synthetic | [JSON](fixtures/05-synthetic-nv6-mesh.json) |
| 06 | Synthetic: 8 GPUs / 4 switches, FM partitions | synthetic | [JSON](fixtures/06-synthetic-nvswitch-eight.json) |
| 07 | Synthetic: GPU-side switch visible, switch API unavailable | synthetic | [JSON](fixtures/07-partial-switch-discovery.json) |
| 08 | Synthetic: GUID switches and explicit trunks | synthetic | [JSON](fixtures/08-synthetic-switch-trunks.json) |
| 09 | Synthetic: two GPUs, independent PCIe root links | synthetic | [JSON](fixtures/09-pcie-separate-roots.json) |
| 10 | Synthetic: four GPUs share one PCIe uplink | synthetic | [JSON](fixtures/10-pcie-shared-uplink.json) |
| 11 | Synthetic: GPUs, NIC and NVMe share uplink | synthetic | [JSON](fixtures/11-pcie-gpu-nic-nvme.json) |
| 12 | Synthetic AMD: device-pair xGMI facts and independent partition modes | synthetic | [JSON](fixtures/12-amd-xgmi-and-modes.json) |
| 13 | Synthetic AMD: shared PCI tree, P2P unsupported | synthetic | [JSON](fixtures/13-amd-pcie-no-p2p.json) |
| 14 | Synthetic Intel: Xe Link fabric-port identities | synthetic | [JSON](fixtures/14-intel-xe-link.json) |
| 15 | Synthetic Furiosa: PCI topology and generic P2P access | synthetic | [JSON](fixtures/15-furiosa-topology.json) |
| 16 | Synthetic Rebellions: numeric distance matrix, PCI locality | synthetic | [JSON](fixtures/16-rebellions-distance.json) |
| 17 | Tenstorrent official N300 topology fixture | vendorFixture | [JSON](fixtures/17-tenstorrent-n300.json) |
| 18 | Local Metal: Apple GPU and shared host memory | liveMeasurement | [JSON](fixtures/18-live-apple-unified.json) |
| 19 | Synthetic Grace-style C2C: known bundle, unresolved CPU endpoint | synthetic | [JSON](fixtures/19-grace-c2c-partial.json) |
| 20 | Synthetic MIG: parent GPU and partitions share one PCI BDF | synthetic | [JSON](fixtures/20-mig-shared-bdf.json) |

## 01-live-pcie-titan-xp

Evidence: **liveMeasurement**

```text
GPU0/1 → 04:10.0 / 04:09.0 → 03:00.0 → 00:03.0
GPU2/3 → 09:10.0 / 09:11.0 → 08:00.0 → 00:02.0
```

12 PCI functions; GPU negotiated widths 16/8/8/8. Port types unknown: structural offer gate blocks.

Full payload: [fixtures/01-live-pcie-titan-xp.json](fixtures/01-live-pcie-titan-xp.json)

## 02-archived-a100-nv12

Evidence: **archivedMeasurement**

```text
GPU0 ⇄ NV12 ⇄ GPU1
24 local port observations; no observed remote port mapping
```

Do not invent 12 matched physical edges from the peer matrix.

Full payload: [fixtures/02-archived-a100-nv12.json](fixtures/02-archived-a100-nv12.json)

## 03-archived-3090-islands

Evidence: **archivedMeasurement**

```text
GPU0 ⇄ NV4 ⇄ GPU3     GPU1 ⇄ NV4 ⇄ GPU2
```

Generic read/write support differs across islands; no fabricated PCI-specific getter result.

Full payload: [fixtures/03-archived-3090-islands.json](fixtures/03-archived-3090-islands.json)

## 04-published-h200-islands

Evidence: **publishedReport**

```text
{GPU0,1,2,3}: all-pair NV6
{GPU4,5,6,7}: all-pair NV6
Across islands: PHB
```

Port graph remains empty; relation matrix is preserved exactly.

Full payload: [fixtures/04-published-h200-islands.json](fixtures/04-published-h200-islands.json)

## 05-synthetic-nv6-mesh

Evidence: **synthetic**

```text
4 GPUs, every pair has 6 direct links
```

72 observations resolve to 36 physical edges. Preserve full topology even if allocation matches a switched fabric.

Full payload: [fixtures/05-synthetic-nv6-mesh.json](fixtures/05-synthetic-nv6-mesh.json)

## 06-synthetic-nvswitch-eight

Evidence: **synthetic**

```text
8 GPUs ── NVLink ── 4 NVSwitches
FM supports overlapping 8/4/2-GPU subsets
```

144 physical edges, not 288. Switch and FM source sections remain independently bounded.

Full payload: [fixtures/06-synthetic-nvswitch-eight.json](fixtures/06-synthetic-nvswitch-eight.json)

## 07-partial-switch-discovery

Evidence: **synthetic**

```text
GPU0 → reported switch BDF
Switch node/remote port unresolved
```

Do not fabricate a switch inventory record or claim zero switches.

Full payload: [fixtures/07-partial-switch-discovery.json](fixtures/07-partial-switch-discovery.json)

## 08-synthetic-switch-trunks

Evidence: **synthetic**

```text
GPU0/1 ─ switch GUID A ══ 2 trunks ══ switch GUID B ─ GPU2/3
```

Switch PCI BDFs unknown; graph survives GUID addressing without a fabricated host-wide bandwidth bucket.

Full payload: [fixtures/08-synthetic-switch-trunks.json](fixtures/08-synthetic-switch-trunks.json)

## 09-pcie-separate-roots

Evidence: **synthetic**

```text
Root0 ═ x16 ═ GPU0
Root1 ═ x16 ═ GPU1
```

No shared PCIe physical edge; this does not prove independent CPU/memory bandwidth.

Full payload: [fixtures/09-pcie-separate-roots.json](fixtures/09-pcie-separate-roots.json)

## 10-pcie-shared-uplink

Evidence: **synthetic**

```text
CPU/root ═ x16 ═ upstream → 4 downstream ports ═ 4 GPUs
```

Count 5 physical links, not 9. The four internal upstream→downstream parent relations have no invented link capacity.

Full payload: [fixtures/10-pcie-shared-uplink.json](fixtures/10-pcie-shared-uplink.json)

## 11-pcie-gpu-nic-nvme

Evidence: **synthetic**

```text
Shared upstream → GPU0, GPU1, NIC, NVMe
```

NIC/NVMe remain PCI facts, not duplicate GPU Device records; no GPU↔NIC direct-access capability invented.

Full payload: [fixtures/11-pcie-gpu-nic-nvme.json](fixtures/11-pcie-gpu-nic-nvme.json)

## 12-amd-xgmi-and-modes

Evidence: **synthetic**

```text
GPU0 ⇄ reported xGMI, 1 hop ⇄ GPU1
```

Do not turn pair-level topology into physical port edges or assume every compute/memory mode combination is valid.

Full payload: [fixtures/12-amd-xgmi-and-modes.json](fixtures/12-amd-xgmi-and-modes.json)

## 13-amd-pcie-no-p2p

Evidence: **synthetic**

```text
Shared PCIe switch → GPU0, GPU1
P2P: unsupported
```

Ancestry is not permission or a P2P capability getter.

Full payload: [fixtures/13-amd-pcie-no-p2p.json](fixtures/13-amd-pcie-no-p2p.json)

## 14-intel-xe-link

Evidence: **synthetic**

```text
Intel GPU0 ⇄ 2 Xe Link ports ⇄ Intel GPU1
```

Preserve fabricId/attachId/portNumber namespace; do not relabel Sysman state 1 as NVML state 1.

Full payload: [fixtures/14-intel-xe-link.json](fixtures/14-intel-xe-link.json)

## 15-furiosa-topology

Evidence: **synthetic**

```text
NPU0 ⇄ Bridge relation ⇄ NPU1
```

Bridge describes a path relationship, not a direct proprietary link or independent read/write/atomic checks.

Full payload: [fixtures/15-furiosa-topology.json](fixtures/15-furiosa-topology.json)

## 16-rebellions-distance

Evidence: **synthetic**

```text
4 NPUs: off-diagonal reported distance = 4
```

Store numeric distance as distance, not a guessed hop count, bandwidth, or P2P result.

Full payload: [fixtures/16-rebellions-distance.json](fixtures/16-rebellions-distance.json)

## 17-tenstorrent-n300

Evidence: **vendorFixture**

```text
Board n300
  PCIe-visible chip0 ⇄ Ethernet 8↔0, 9↔1 ⇄ chip1
```

Two compute Devices share a board; only chip0 is MMIO-capable. No made-up PCI BDF for chip1.

Full payload: [fixtures/17-tenstorrent-n300.json](fixtures/17-tenstorrent-n300.json)

## 18-live-apple-unified

Evidence: **liveMeasurement**

```text
CPU + Apple GPU → one host physical memory domain
```

Only one physical RAM capacity; Metal working-set recommendation is not added as VRAM or treated as a per-tenant limit.

Full payload: [fixtures/18-live-apple-unified.json](fixtures/18-live-apple-unified.json)

## 19-grace-c2c-partial

Evidence: **synthetic**

```text
GPU ⇄ C2C bundle ⇄ unresolved CPU
CPU LPDDR ≠ GPU HBM
```

C2C does not turn distinct physical memory pools into Apple-style unified backing; unknown endpoint blocks readiness.

Full payload: [fixtures/19-grace-c2c-partial.json](fixtures/19-grace-c2c-partial.json)

## 20-mig-shared-bdf

Evidence: **synthetic**

```text
GPU0 / PCI 01:00.0
 ├─ slice0 / same BDF
 └─ slice1 / same BDF
```

BDF is a location, not unique Device identity; do not duplicate the physical PCIe link or HBM pool.

Full payload: [fixtures/20-mig-shared-bdf.json](fixtures/20-mig-shared-bdf.json)
