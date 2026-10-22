"""Deterministic offline fixtures. Measured/public evidence is never padded with invented ports."""
import copy
import decimal
import hashlib
import itertools
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).parent
OUT = ROOT / "fixtures"
EVIDENCE = ROOT / "evidence"
OUT.mkdir(exist_ok=True)
NOW = "1800000000"  # synthetic fixture clock, never a measurement timestamp
INDEX = []


def ref(source, id):
    return dict(kind="device", source=source, id=id)


def native(namespace, value):
    return dict(namespace=namespace, value=value)


def identifier(namespace, value, scope="report"):
    return dict(namespace=namespace, value=str(value), scope=scope)


def section(kind, data, quality="complete", issues=None, now=NOW):
    return dict(scope=dict(kind="unknown" if data is None else "apiVisible",targets=[]),
                observedAt=now, lastSuccessAt=now if data is not None else None, retained=False,
                quality=quality, issues=issues or [], lastGood=None if data is None else dict(kind=kind, data=data))


def issue(field, code):
    return dict(field=field, code=code)


def fixture(id, title, kind="synthetic", references=None, notes=None, now=NOW):
    return dict(id=id, title=title, evidence=dict(kind=kind, references=references or [], notes=notes or []),
                profile=dict(version=1, bootId=None, sections={}), observation=dict(bootId=None, sections={}))


def report(f, source):
    sections = f["profile"]["sections"]
    if source not in sections:
        sections[source] = section("devices", dict(devices=[], links=[], peers=[], memoryRelations=[], partitioning=[], fabric=[]))
    return sections[source]["lastGood"]["data"]


def device(f, source, id, kind="gpu", address=None, name=None, identifiers=None, parent=None):
    d = dict(id=id, kind=kind, vendor="nvidia" if source.startswith("nvidia") else source, name=name, identifiers=identifiers or [], parent=parent,
             pciAddresses=None if address is None else [address], hostNumaNodes=None, cpuAffinity=None, properties=[])
    report(f, source)["devices"].append(d)
    return d


def facts(api, targets, data, quality="complete", enumeration="complete", issues=None):
    return dict(api=api, apiVersion=None, targets=targets, enumeration=enumeration,
                result=dict(quality=quality, data=data, issues=issues or []))


def endpoint(node=None, port=None, namespace="mock.port", ids=None, scope="host"):
    return dict(node=node, identifiers=ids or [], port=None if port is None else dict(namespace=namespace, value=str(port)),
                reportedType=None, scope=scope)


def link(id, tech, local, remote=None, scope="port", count=None, hops=None, state=None, rates=None, version=None):
    return dict(id=id, technology=tech, scope=scope, local=local, remote=remote, version=version,
                reportedLinkCount=count, reportedHopCount=hops, state=state, rates=rates or [])


def capability(status, namespace="mock.capability", value=None):
    return dict(status=status, reported=None if value is None else native(namespace, value))


def peer(a, b, transport=None, read=None, write=None, access=None, relationship=None, distance=None):
    return dict(**{"from": a, "to": b}, transport=transport, access=access, read=read, write=write,
                atomics=None, relationship=relationship, distance=None if distance is None else str(distance))


def pci(address, parent, express, width=16, node=0, speed="16.0 GT/s PCIe", cls=None):
    return dict(address=address, parentAddress=parent, classCode=cls or ("0x030200" if express == 0 else "0x060400"),
                expressType=express, portNumber=None, numaNode=node, iommuGroup=None,
                maximumLinkSpeed=speed, maximumLinkWidth=width, bridgeBuses=None, acs=None,
                resetMethods=None, virtualFunctionOf=None)


def add_pci(f, rows, currents=True):
    f["profile"]["sections"]["pci"] = section("pci", rows)
    if currents:
        f["observation"]["sections"]["pci"] = dict(observedAt=NOW, quality="complete", issues=[], data=[
            dict(id=r["address"], values={"linkSpeed": dict(kind="state", value=r["maximumLinkSpeed"]),
                 "linkWidth": dict(kind="quantity", value=str(r["maximumLinkWidth"]))}) for r in rows])


def switched_pci(f, source="nvidia", count=4, first=0):
    rows = [pci("0000:00:01.0", None, 4), pci("0000:01:00.0", "0000:00:01.0", 5)]
    for i in range(count):
        down = f"0000:02:{i:02x}.0"; addr = f"0000:{3+i:02x}:00.0"
        rows.extend([pci(down, "0000:01:00.0", 6), pci(addr, down, 0)])
        device(f, source, f"g{first+i}", address=addr)
    add_pci(f, rows)


def direct_pci(f, source="nvidia", count=2):
    rows=[]
    for i in range(count):
        root=f"0000:00:{i+1:02x}.0"; addr=f"0000:{i+1:02x}:00.0"
        rows.extend([pci(root,None,4,node=i),pci(addr,root,0,node=i)])
        d=device(f,source,f"g{i}",address=addr);d["hostNumaNodes"]=[i]
    add_pci(f,rows)


def write(f, diagram, assertion):
    # Section quality must not conceal a failed/partial nested topology query.
    for s in f["profile"]["sections"].values():
        if f["evidence"]["kind"] == "synthetic" and s["lastGood"] is not None:
            s["scope"] = dict(kind="host",targets=[])
        if not s["lastGood"] or s["lastGood"]["kind"] != "devices": continue
        for key in ["links", "peers", "memoryRelations", "partitioning", "fabric"]:
            for fs in s["lastGood"]["data"][key]:
                if fs["result"]["quality"] in ("partial", "unavailable"):
                    s["quality"] = "partial"
                    s["issues"].append(issue(key, "nested_query_" + fs["result"]["quality"]))
    # Emit the production MachineProfile shape, including existing specification fields.
    for s in f["profile"]["sections"].values():
        if not s["lastGood"]: continue
        kind, data = s["lastGood"]["kind"], s["lastGood"]["data"]
        if kind == "devices":
            for d in data["devices"]:
                for key in ["architecture", "driverVersion", "firmwareVersion", "vbiosVersion", "boardPartNumber", "reportedMemoryBytes", "computeCapability", "computeUnits", "computeUnitKind", "memoryBusBits", "maximumGraphicsMhz", "maximumMemoryMhz", "defaultPowerMw", "minimumPowerMw", "maximumPowerMw", "eccCurrent", "eccPending", "migCurrent", "migPending", "displayActive", "multiGpuBoard", "boardId"]:
                    d.setdefault(key, None)
                d.setdefault("identityKind", "")
                d.setdefault("pciAddress", None)
                d.setdefault("memoryKind", "")
                d.setdefault("memoryRelationship", "")
                d.setdefault("details", {})
        elif kind == "pci":
            for d in data:
                for key in ["vendorId", "deviceId", "subsystemVendorId", "subsystemDeviceId", "driver", "sriovTotalVfs"]:
                    d.setdefault(key, None)
                for key in ["expressType", "portNumber", "acs", "virtualFunctionOf", "bridgeBuses"]:
                    if d.get(key) is None: d.pop(key, None)
                if isinstance(d["resetMethods"], list): d["resetMethods"] = " ".join(d["resetMethods"])
        elif kind == "memory":
            for d in data:
                d.update(reportedBytes=None, consumers=[], relationship="unresolved", enforcement="unknown")
            s["lastGood"]["data"] = dict(osTotalBytes=None, cgroupLimitBytes=None, hugePageBytes=None, dimms=[], eccControllers=[], domains=data)
    (OUT/(f["id"]+".json")).write_text(json.dumps(f,indent=2)+"\n")
    INDEX.append(dict(id=f["id"],title=f["title"],evidence=f["evidence"]["kind"],file="fixtures/"+f["id"]+".json",
                      diagram=diagram,check=assertion))


def parse_capture(name, id, title, kind):
    text=re.sub(r"\x1b\[[0-9;]*m","",(EVIDENCE/name).read_text())
    now=json.loads((EVIDENCE/"times.json").read_text())[name]["probeStartedAt"]
    f=fixture(id,title,kind,["evidence/"+name],
              ["Only observed fields are populated. GPU indices are report references, not durable identity.",
               "Time is the archived local probe start, not a per-getter hardware timestamp. No throughput/guest isolation test."],now)
    ds={}
    for line in text.splitlines():
        m=re.fullmatch(r"(\d+), (GPU-[^,]+), ([^,]+), ([0-9A-Fa-f:.]+)",line.strip())
        if not m:continue
        index,uuid,name_,address=m.groups();domain,bus,slot=address.lower().split(":")
        address=f"{int(domain,16):04x}:{bus}:{slot}"
        ds[int(index)]=device(f,"nvidia","g"+index,address=address,name=name_,identifiers=[identifier("nvml.uuid",uuid,"device")])
    n=len(ds); assert n>0
    matrices={};current=None
    for line in text.splitlines():
        if line.startswith("=== "):
            current=line.strip("= \n");matrices.setdefault(current,{})
        m=re.match(r"\s*GPU(\d+)\s+(.*)",line)
        if m and current and len(m.group(2).split())>=n:
            values=m.group(2).split();matrices[current][int(m.group(1))]=values[:n]
            if current=="TOPOLOGY" and int(m.group(1)) in ds and len(values)>=n+2:
                d=ds[int(m.group(1))];d["cpuAffinity"]=values[n]
                d["hostNumaNodes"]=[int(values[n+1])] if values[n+1].isdigit() else None
    checks=[]
    for a,b in itertools.permutations(sorted(ds),2):
        rel=matrices.get("TOPOLOGY",{}).get(a,[None]*n)[b]
        statuses=[]
        for key in ["P2P READ", "P2P WRITE"]:
            matrix=next((v for k,v in matrices.items() if k.startswith(key)),{})
            val=matrix.get(a,[None]*n)[b]
            statuses.append(None if val is None else capability("supported" if val=="OK" else "unknown" if val=="U" else "unsupported","nvidia-smi.topo-p2p",val))
        checks.append(peer(ref("nvidia",f"g{a}"),ref("nvidia",f"g{b}"),read=statuses[0],write=statuses[1],
                           relationship=None if rel is None else native("nvidia-smi.topo",rel)))
    targets=[ref("nvidia",d["id"]) for d in ds.values()]
    report(f,"nvidia")["peers"]=[facts("nvidia-smi topo -m / -p2p r / -p2p w",targets,checks)]
    links=[];owner=None;in_links=False
    for line in text.splitlines():
        if line.startswith("=== "): in_links="NVLINK" in line and "REMOTE" not in line
        if not in_links:continue
        m=re.match(r"GPU (\d+):",line)
        if m:owner=int(m.group(1))
        m=re.search(r"Link (\d+): (.+)",line)
        if m and owner in ds:
            port,value=m.groups();rates=[]
            speed=re.fullmatch(r"([0-9.]+) GB/s",value.strip())
            if speed:
                rates=[dict(value=str(int(decimal.Decimal(speed.group(1))*1000000000)),unit="bytesPerSecond",direction="unspecified",kind="reported",scope="localPort")]
            links.append(link(f"g{owner}/nvlink/{port}","nvLink",endpoint(ref("nvidia",f"g{owner}"),port,"nvml.linkIndex"),
                              state=native("nvidia-smi.nvlink-status",value.strip()),rates=rates))
    report(f,"nvidia")["links"]=[facts("nvidia-smi nvlink -s",targets,links,quality="partial",enumeration="unknown",
                                           issues=[issue("remote", "remote_ports_not_captured"),issue("enumeration","absence_not_proven_by_empty_stdout")])]
    rows=[];values=[];ports={}
    for line in text.splitlines():
        p=line.split("\t")
        if p[0]=="PORT":ports[p[1]]=(None if p[2]=="?" else int(p[2]),None if p[3]=="?" else int(p[3]))
        if p[0]!="PCI":continue
        _,addr,path,cls,node,maxspeed,maxwidth,speed,width,runtime=p
        chain=re.findall(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]",path)
        row=pci(addr,chain[-2] if len(chain)>1 else None,None,None if maxwidth=="?" else int(maxwidth),
                None if node=="?" else int(node),None if maxspeed=="?" else maxspeed,cls)
        rows.append(row);v={}
        if speed!="?":v["linkSpeed"]=dict(kind="state",value=speed)
        if width!="?":v["linkWidth"]=dict(kind="quantity",value=width)
        values.append(dict(id=addr,values=v))
    if rows:
        for r in rows:r["expressType"],r["portNumber"]=ports.get(r["address"],(None,None))
        missing=[issue(r["address"]+"/expressType","pci_port_type_unavailable") for r in rows if r["expressType"] is None]
        f["profile"]["sections"]["pci"]=section("pci",rows,"partial" if missing else "complete",missing,now)
        f["observation"]["sections"]["pci"]=dict(observedAt=now,quality="complete",data=values,issues=[])
    else:f["profile"]["sections"]["pci"]=section("pci",None,"unavailable",[issue("pci","not_captured")],now)
    f["profile"]["sections"]["nvidia"]["observedAt"]=now
    f["profile"]["sections"]["nvidia"]["lastSuccessAt"]=now
    for s in f["profile"]["sections"].values():
        if s["lastGood"] is not None:s["scope"]=dict(kind="selectedDevices",targets=targets)
    f["evidence"]["notes"].append("Only assigned GPUs and their ancestors were queried; not a full-host inventory or isolation qualification.")
    return f


f=parse_capture("vast-titan-xp.txt","01-live-pcie-titan-xp","Vast: 4×TITAN Xp, visible shared ancestors, unknown port types","liveMeasurement")
write(f,"GPU0/1 → 04:10.0 / 04:09.0 → 03:00.0 → 00:03.0\nGPU2/3 → 09:10.0 / 09:11.0 → 08:00.0 → 00:02.0",
      "12 PCI functions; GPU negotiated widths 16/8/8/8. Port types unknown: structural offer gate blocks.")
f=parse_capture("vast-a100.txt","02-archived-a100-nv12","Archived Vast: A100 pair, NV12 without remote port capture","archivedMeasurement")
write(f,"GPU0 ⇄ NV12 ⇄ GPU1\n24 local port observations; no observed remote port mapping","Do not invent 12 matched physical edges from the peer matrix.")
f=parse_capture("vast-3090.txt","03-archived-3090-islands","Archived Vast: four RTX 3090, two NV4 islands","archivedMeasurement")
write(f,"GPU0 ⇄ NV4 ⇄ GPU3     GPU1 ⇄ NV4 ⇄ GPU2","Generic read/write support differs across islands; no fabricated PCI-specific getter result.")

f=fixture("04-published-h200-islands","Published H200: two NV6 four-GPU islands","publishedReport",
          ["https://github.com/vllm-project/vllm/issues/48823","evidence/h200-published.txt"],
          ["Published topology matrix, not our measurement. No UUIDs, ports, bandwidth or P2P capabilities inferred."])
text=(EVIDENCE/"h200-published.txt").read_text();matrix={}
for line in text.splitlines():
    m=re.match(r"GPU([0-7])\s+(.*)",line)
    if m and "NV6" in m.group(2):matrix[int(m.group(1))]=m.group(2).split()[:8]
assert len(matrix)==8
for i in range(8):device(f,"nvidia",f"g{i}",name="H200 (published report)")
ps=[peer(ref("nvidia",f"g{a}"),ref("nvidia",f"g{b}"),relationship=native("nvidia-smi.topo",matrix[a][b])) for a,b in itertools.permutations(range(8),2)]
report(f,"nvidia")["peers"]=[facts("published nvidia-smi topo -m",[ref("nvidia",f"g{i}") for i in range(8)],ps)]
write(f,"{GPU0,1,2,3}: all-pair NV6\n{GPU4,5,6,7}: all-pair NV6\nAcross islands: PHB","Port graph remains empty; relation matrix is preserved exactly.")


def pair_links(f,a,b,count=1,technology="nvLink",namespace="nvml.linkIndex"):
    # Deterministic synthetic wiring with reversed remote indices, never claimed measured.
    for owner,other in [(a,b),(b,a)]:
        r=report(f,owner["source"])
        api="NVML scoped fields" if owner["source"]=="nvidia" else "DCGM NSCQ port getters" if owner["source"]=="nvidiaSwitch" else "Level Zero Sysman fabric ports"
        fs=next((x for x in r["links"] if x["api"]==api),None)
        if fs is None:fs=facts(api,[],[]);r["links"].append(fs)
        if owner not in fs["targets"]:fs["targets"].append(owner)
    def getfs(n):return report(f,n["source"])["links"][0]
    pa=sum(x["local"]["node"]==a for x in getfs(a)["result"]["data"])
    pb=sum(x["local"]["node"]==b for x in getfs(b)["result"]["data"])
    for i in range(count):
        for owner,other,p,q in [(a,b,pa+i,pb+count-1-i),(b,a,pb+count-1-i,pa+i)]:
            ns="dcgm.port" if owner["source"]=="nvidiaSwitch" else namespace
            remote_ns="dcgm.port" if other["source"]=="nvidiaSwitch" else namespace
            state=native("dcgm.linkStatus",2) if owner["source"]=="nvidiaSwitch" else native("nvml.linkState",1) if owner["source"]=="nvidia" else native("zes.fabricPortStatus",1)
            getfs(owner)["result"]["data"].append(link(f"{owner['id']}/{technology}/{p}",technology,
                endpoint(owner,p,ns),endpoint(other,q,remote_ns),state=state))


def nvidia_peers(f,ids):
    report(f,"nvidia")["peers"]=[facts("NVML nvlink P2P capability",[ref("nvidia",x) for x in ids],
        [peer(ref("nvidia",a),ref("nvidia",b),"nvLink",access=capability("supported","nvml.p2pStatus",0)) for a,b in itertools.permutations(ids,2)])]


f=fixture("05-synthetic-nv6-mesh","Synthetic: four-way NV6 physical mesh",references=["NVIDIA NVML scoped remote-link fields"],notes=["All identities, states and port mappings synthetic."])
for i in range(4):device(f,"nvidia",f"g{i}")
for a,b in itertools.combinations(range(4),2):pair_links(f,ref("nvidia",f"g{a}"),ref("nvidia",f"g{b}"),6)
nvidia_peers(f,[f"g{i}" for i in range(4)])
write(f,"4 GPUs, every pair has 6 direct links","72 observations resolve to 36 physical edges. Preserve full topology even if allocation matches a switched fabric.")

f=fixture("06-synthetic-nvswitch-eight","Synthetic: 8 GPUs / 4 switches, FM partitions",references=["https://docs.nvidia.com/datacenter/tesla/fabric-manager-user-guide/index.html"],notes=["4/4/5/5 ports per GPU are synthetic, not a certified platform wiring map. Supported FM subsets are not simultaneous deployment permission."])
for i in range(8):device(f,"nvidia",f"g{i}",identifiers=[identifier("nvml.moduleId",i+1,"boot")])
for i in range(4):device(f,"nvidiaSwitch",f"s{i}",kind="switch",identifiers=[identifier("nscq.uuid",f"mock-switch-{i}")])
for i in range(8):
    for j,n in enumerate([4,4,5,5]):pair_links(f,ref("nvidia",f"g{i}"),ref("nvidiaSwitch",f"s{j}"),n)
nvidia_peers(f,[f"g{i}" for i in range(8)])
for i in range(8):
    d=ref("nvidia",f"g{i}")
    report(f,"nvidia")["fabric"].append(facts("nvmlDeviceGetGpuFabricInfoV",[d],[dict(device=d,apiVersion=4,state=native("nvml.fabricState",3),status=native("nvml.return",0),clusterUuid="00000000-0000-4000-8000-000000000001",cliques=[dict(kind=0,id=7)],healthMask="0",healthSummary=native("nvml.fabricHealth",0))]))
sets=[[0,1,2,3,4,5,6,7],[0,1,2,3],[4,5,6,7],[0,2],[1,3],[4,6],[5,7]]
parts=[dict(id=100+i,members=[dict(device=ref("nvidia",f"g{j}"),physicalId=j+1,uuid=None,pciAddress=None,availableNvlinks=18,maximumNvlinks=18,lineRateMegabytesPerSecond="25000") for j in group]) for i,group in enumerate(sets)]
report(f,"nvidiaFabric")["partitioning"]=[facts("fmGetSupportedFabricPartitions / fmGetActivatedFabricPartitions",[ref("nvidia",f"g{i}") for i in range(8)],
    [dict(type="fabricManager",apiVersion=2,supported=parts,activatedIds=[])])]
write(f,"8 GPUs ── NVLink ── 4 NVSwitches\nFM supports overlapping 8/4/2-GPU subsets","144 physical edges, not 288. Switch and FM source sections remain independently bounded.")

f=fixture("07-partial-switch-discovery","Synthetic: GPU-side switch visible, switch API unavailable")
device(f,"nvidia","g0",address="0000:20:00.0")
remote=endpoint(ids=[identifier("nvml.remotePciAddress","0000:60:00.0","boot")],scope="unknown");remote["reportedType"]=native("nvml.remoteDeviceType",2)
report(f,"nvidia")["links"]=[facts("NVML remote PCI/type",[ref("nvidia","g0")],[link("g0/nvlink/0","nvLink",endpoint(ref("nvidia","g0"),0,"nvml.linkIndex"),remote)],"partial","partial",[issue("remote.port","not_supported")])]
f["profile"]["sections"]["nvidiaSwitch"]=section("devices",None,"unavailable",[issue("collector","switch_api_unavailable")])
write(f,"GPU0 → reported switch BDF\nSwitch node/remote port unresolved","Do not fabricate a switch inventory record or claim zero switches.")

f=fixture("08-synthetic-switch-trunks","Synthetic: GUID switches and explicit trunks")
for i in range(4):device(f,"nvidia",f"g{i}")
for i in range(2):device(f,"nvidiaSwitch",f"s{i}",kind="switch",identifiers=[identifier("nvsdm.guid",f"0x000000000000100{i}","device")])
for i in range(4):pair_links(f,ref("nvidia",f"g{i}"),ref("nvidiaSwitch",f"s{i//2}"),2)
pair_links(f,ref("nvidiaSwitch","s0"),ref("nvidiaSwitch","s1"),2)
# Report native NVSDM state namespace instead of pretending DCGM and NVSDM numeric enums match.
for fs in report(f,"nvidiaSwitch")["links"]:
    fs["api"]="NVSDM port remote/device GUID queries"
    for l in fs["result"]["data"]:l["state"]=native("nvsdm.portState",4)
for src in ["nvidia", "nvidiaSwitch"]:
    for fs in report(f,src)["links"]:
        for l in fs["result"]["data"]:
            for e in [l["local"],l["remote"]]:
                if e["node"]["source"] == "nvidiaSwitch":e["port"]["namespace"]="nvsdm.portNumber"
write(f,"GPU0/1 ─ switch GUID A ══ 2 trunks ══ switch GUID B ─ GPU2/3","Switch PCI BDFs unknown; graph survives GUID addressing without a fabricated host-wide bandwidth bucket.")

f=fixture("09-pcie-separate-roots","Synthetic: two GPUs, independent PCIe root links")
direct_pci(f);write(f,"Root0 ═ x16 ═ GPU0\nRoot1 ═ x16 ═ GPU1","No shared PCIe physical edge; this does not prove independent CPU/memory bandwidth.")
f=fixture("10-pcie-shared-uplink","Synthetic: four GPUs share one PCIe uplink")
switched_pci(f);write(f,"CPU/root ═ x16 ═ upstream → 4 downstream ports ═ 4 GPUs","Count 5 physical links, not 9. The four internal upstream→downstream parent relations have no invented link capacity.")
f=fixture("11-pcie-gpu-nic-nvme","Synthetic: GPUs, NIC and NVMe share uplink")
switched_pci(f,count=2)
rows=f["profile"]["sections"]["pci"]["lastGood"]["data"]
for i,cls,width in [(2,"0x020000",16),(3,"0x010802",4)]:
    down=f"0000:02:{i:02x}.0";addr=f"0000:{i+3:02x}:00.0"
    rows.extend([pci(down,"0000:01:00.0",6,width),pci(addr,down,0,width,cls=cls)])
add_pci(f,rows)
write(f,"Shared upstream → GPU0, GPU1, NIC, NVMe","NIC/NVMe remain PCI facts, not duplicate GPU Device records; no GPU↔NIC direct-access capability invented.")

f=fixture("12-amd-xgmi-and-modes","Synthetic AMD: device-pair xGMI facts and independent partition modes",references=["https://github.com/ROCm/amdsmi/blob/amd-staging/include/amd_smi/amdsmi.h"],notes=["API-shaped synthetic values, not tested on an AMD host. No per-port xGMI mapping claimed."])
direct_pci(f,"amd")
ls=[link(f"g{a}-g{b}","xgmi",endpoint(ref("amd",f"g{a}")),endpoint(ref("amd",f"g{b}")),"devicePair",hops=1) for a,b in [(0,1),(1,0)]]
report(f,"amd")["links"]=[facts("amdsmi_topo_get_link_type",[ref("amd","g0"),ref("amd","g1")],ls)]
report(f,"amd")["partitioning"]=[facts("amdgpu partition sysfs",[ref("amd","g0")],[dict(type="amd",device=ref("amd","g0"),computeModes=["SPX","CPX"],memoryModes=["NPS1","NPS4"],currentComputeMode="SPX",currentMemoryMode="NPS1")])]
write(f,"GPU0 ⇄ reported xGMI, 1 hop ⇄ GPU1","Do not turn pair-level topology into physical port edges or assume every compute/memory mode combination is valid.")

f=fixture("13-amd-pcie-no-p2p","Synthetic AMD: shared PCI tree, P2P unsupported")
switched_pci(f,"amd",count=2)
report(f,"amd")["peers"]=[facts("amdsmi_topo_get_p2p_status",[ref("amd","g0"),ref("amd","g1")],
    [peer(ref("amd",f"g{a}"),ref("amd",f"g{b}"),"pcie",access=capability("unsupported")) for a,b in [(0,1),(1,0)]])]
write(f,"Shared PCIe switch → GPU0, GPU1\nP2P: unsupported","Ancestry is not permission or a P2P capability getter.")

f=fixture("14-intel-xe-link","Synthetic Intel: Xe Link fabric-port identities",references=["https://github.com/oneapi-src/level-zero/blob/master/include/zes_api.h"])
direct_pci(f,"intel");pair_links(f,ref("intel","g0"),ref("intel","g1"),2,"xeLink","zes.fabricPortId")
# Sysman port identities are composite, not a globally meaningful port ordinal.
for l in report(f,"intel")["links"][0]["result"]["data"]:
    for e in [l["local"],l["remote"]]:e["port"]["value"]=f"fabric={1 if e['node']['id']=='g0' else 2};attach=0;port={e['port']['value']}"
write(f,"Intel GPU0 ⇄ 2 Xe Link ports ⇄ Intel GPU1","Preserve fabricId/attachId/portNumber namespace; do not relabel Sysman state 1 as NVML state 1.")

f=fixture("15-furiosa-topology","Synthetic Furiosa: PCI topology and generic P2P access",references=["https://developer.furiosa.ai/latest/en/device_management/system_management_interface/furiosa_smi_lib.html"])
switched_pci(f,"furiosa",count=2)
for d in report(f,"furiosa")["devices"]:d["kind"]="npu"
report(f,"furiosa")["peers"]=[facts("Furiosa SMI Topology",[ref("furiosa","g0"),ref("furiosa","g1")],
    [peer(ref("furiosa",f"g{a}"),ref("furiosa",f"g{b}"),access=capability("supported"),relationship=native("furiosa.topology.linkType","Bridge")) for a,b in [(0,1),(1,0)]])]
write(f,"NPU0 ⇄ Bridge relation ⇄ NPU1","Bridge describes a path relationship, not a direct proprietary link or independent read/write/atomic checks.")

f=fixture("16-rebellions-distance","Synthetic Rebellions: numeric distance matrix, PCI locality",references=["https://docs.rbln.ai/latest/software/system_management/management_tools/rbln_smi.html"],notes=["Distance 4 follows a documentation example, not four PCIe hops. No peer capability result was supplied."])
switched_pci(f,"rebellions",count=4)
for d in report(f,"rebellions")["devices"]:d["kind"]="npu";d["hostNumaNodes"]=[0];d["cpuAffinity"]="0-15"
report(f,"rebellions")["peers"]=[facts("rbln-smi --topo",[ref("rebellions",f"g{i}") for i in range(4)],
    [peer(ref("rebellions",f"g{a}"),ref("rebellions",f"g{b}"),relationship=native("rbln.deviceDistance",4),distance=4) for a,b in itertools.permutations(range(4),2)])]
write(f,"4 NPUs: off-diagonal reported distance = 4","Store numeric distance as distance, not a guessed hop count, bandwidth, or P2P result.")

f=fixture("17-tenstorrent-n300","Tenstorrent official N300 topology fixture","vendorFixture",["evidence/tt-n300.yaml","https://github.com/tenstorrent/tt-umd/blob/main/tests/cluster_descriptor_examples/wormhole_N300.yaml"],
          ["Vendor test fixture, not our measurement. PCI index 0 is not a BDF. Do not run UMD initialization/retraining as an assumed read-only collector."])
board=device(f,"tenstorrent","board0","board",name="n300",identifiers=[identifier("tt.boardId","72058994491072686")])
for i in range(2):
    d=device(f,"tenstorrent",f"chip{i}","compute",parent=ref("tenstorrent","board0"))
    d["properties"]=[native("tt.chipsWithMmio",i==0)]
    if i==1:d["pciAddresses"]=[]
    if i==0:d["identifiers"]=[identifier("tt.pcieIndex",0)]
ls=[]
for a,b in [(8,0),(9,1)]:
    for i,j,p,q in [(0,1,a,b),(1,0,b,a)]:ls.append(link(f"chip{i}/eth/{p}","ethernet",endpoint(ref("tenstorrent",f"chip{i}"),p,"tt.ethernetChannel"),endpoint(ref("tenstorrent",f"chip{j}"),q,"tt.ethernetChannel")))
report(f,"tenstorrent")["links"]=[facts("TT UMD cluster descriptor",[ref("tenstorrent","chip0"),ref("tenstorrent","chip1")],ls)]
write(f,"Board n300\n  PCIe-visible chip0 ⇄ Ethernet 8↔0, 9↔1 ⇄ chip1","Two compute Devices share a board; only chip0 is MMIO-capable. No made-up PCI BDF for chip1.")

raw=json.loads((EVIDENCE/"metal.json").read_text())
f=fixture("18-live-apple-unified","Local Metal: Apple GPU and shared host memory","liveMeasurement",["evidence/metal.json","https://developer.apple.com/documentation/metal/mtldevice/hasunifiedmemory"],
          ["Actual read-only local Metal query. Registry ID is boot-scoped. Recommended working set and max buffer length are not reservations or hardware slices."],raw["observedAt"])
f["profile"]["sections"]["memory"]=section("memory",[dict(id="host-memory",physicalBytes=raw["physicalMemoryBytes"],kind="hostPhysical")],now=raw["observedAt"])
for i,row in enumerate(raw["devices"]):
    d=device(f,"apple",f"g{i}",name=row["name"],identifiers=[identifier("metal.registryId",row["registryId"],"boot")])
    d["properties"]=[native("metal.hasUnifiedMemory",row["hasUnifiedMemory"]),native("metal.recommendedMaxWorkingSetSize",row["recommendedMaxWorkingSetSize"]),native("metal.maxBufferLength",row["maxBufferLength"])]
    if row["hasUnifiedMemory"]:
        report(f,"apple")["memoryRelations"].append(facts("Metal.hasUnifiedMemory",[ref("apple",f"g{i}")],[dict(device=ref("apple",f"g{i}"),domain=dict(kind="memory",id="host-memory"),relationship="sharedWithHost",reportedBytes=None)]))
report(f,"apple")["partitioning"]=[facts("Metal public partition capabilities",[ref("apple",f"g{i}") for i in range(len(raw["devices"]))],None,"unavailable","unknown",[issue("partitioning","not_collected_no_hardware_slice_claim")])]
f["profile"]["sections"]["apple"]["observedAt"]=raw["observedAt"];f["profile"]["sections"]["apple"]["lastSuccessAt"]=raw["observedAt"]
write(f,"CPU + Apple GPU → one host physical memory domain","Only one physical RAM capacity; Metal working-set recommendation is not added as VRAM or treated as a per-tenant limit.")

f=fixture("19-grace-c2c-partial","Synthetic Grace-style C2C: known bundle, unresolved CPU endpoint",references=["https://docs.nvidia.com/dgx/dgxgb200-user-guide/hardware.html", "https://github.com/NVIDIA/go-nvml/blob/main/pkg/nvml/nvml.h", "evidence/nvml-c2c-fields.txt"],notes=["Synthetic NVML field-170 count, not a claimed SKU link count or live C2C port/CPU mapping getter. No 900 GB/s per GPU is fabricated."])
device(f,"nvidia","g0")
report(f,"nvidia")["links"]=[facts("nvmlDeviceGetFieldValues: NVML_FI_DEV_C2C_LINK_COUNT (170)",[ref("nvidia","g0")],[link("g0/c2c","nvLinkC2c",endpoint(ref("nvidia","g0")),scope="bundle",count=2)],"partial","unknown",[issue("remote","cpu_endpoint_not_resolved")])]
f["profile"]["sections"]["memory"]=section("memory",[dict(id="cpu-lpddr",physicalBytes=None,kind="lpddr"),dict(id="gpu-hbm",physicalBytes=None,kind="hbm")])
report(f,"nvidia")["memoryRelations"]=[facts("synthetic memory association",[ref("nvidia","g0")],[dict(device=ref("nvidia","g0"),domain=dict(kind="memory",id="gpu-hbm"),relationship="dedicated",reportedBytes=None)])]
write(f,"GPU ⇄ C2C bundle ⇄ unresolved CPU\nCPU LPDDR ≠ GPU HBM","C2C does not turn distinct physical memory pools into Apple-style unified backing; unknown endpoint blocks readiness.")

f=fixture("20-mig-shared-bdf","Synthetic MIG: parent GPU and partitions share one PCI BDF",references=["https://docs.nvidia.com/datacenter/tesla/mig-user-guide/"],notes=["Synthetic profile/resource values, not a certified SKU profile. MIG is not automatically full-GPU VM passthrough."])
direct_pci(f,count=1)
for i in range(2):device(f,"nvidia",f"slice{i}",kind="partition",address="0000:01:00.0",parent=ref("nvidia","g0"),identifiers=[identifier("nvml.migUuid",f"mock-mig-{i}","driver")])
report(f,"nvidia")["partitioning"]=[facts("NVML MIG profiles/instances",[ref("nvidia","g0")],[dict(type="nvidiaMig",device=ref("nvidia","g0"),current=True,pending=True,profiles=[dict(scope=dict(type="gpuInstance"),id=0,sliceCount=1,memorySizeMegabytes=None,multiprocessorCount=None)],instances=[ref("nvidia","slice0"),ref("nvidia","slice1")])])]
f["profile"]["sections"]["memory"]=section("memory",[dict(id="hbm",physicalBytes="85899345920",kind="hbm")])
report(f,"nvidia")["memoryRelations"]=[facts("synthetic MIG memory binding",[ref("nvidia","slice0"),ref("nvidia","slice1")],[dict(device=ref("nvidia",f"slice{i}"),domain=dict(kind="memory",id="hbm"),relationship="partitionOf",reportedBytes=None) for i in range(2)])]
write(f,"GPU0 / PCI 01:00.0\n ├─ slice0 / same BDF\n └─ slice1 / same BDF","BDF is a location, not unique Device identity; do not duplicate the physical PCIe link or HBM pool.")

assert len(INDEX)==20
(ROOT/"scenarios.json").write_text(json.dumps(INDEX,indent=2)+"\n")
lines=["# 20 topology representations", "", "Measured, published, vendor-fixture and synthetic evidence are distinct. Every JSON embeds the production `MachineProfile` and `MachineObservation` types; only the evidence envelope is test-only. No fixture is a deployment authorization.", "", "| # | Case | Evidence | JSON |", "|---|---|---|---|"]
for i,x in enumerate(INDEX,1):lines.append(f"| {i:02} | {x['title']} | {x['evidence']} | [JSON]({x['file']}) |")
for x in INDEX:lines.extend(["",f"## {x['id']}","",f"Evidence: **{x['evidence']}**", "", "```text",x['diagram'],"```","",x['check'],"",f"Full payload: [{x['file']}]({x['file']})"])
(ROOT/"SCENARIOS.md").write_text("\n".join(lines)+"\n")
