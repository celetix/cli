#!/bin/bash
# Read only assigned GPUs and their PCI ancestors; no benchmark, MMIO or configuration writes.
set -u
export LC_ALL=C
printf '\n=== ASSIGNED GPUS ===\n'
timeout 15 nvidia-smi --query-gpu=index,uuid,name,pci.bus_id --format=csv,noheader
printf '\n=== TOPOLOGY ===\n'
timeout 15 nvidia-smi topo -m
printf '\n=== P2P READ ===\n'
timeout 15 nvidia-smi topo -p2p r
printf '\n=== P2P WRITE ===\n'
timeout 15 nvidia-smi topo -p2p w
printf '\n=== NVLINK ===\n'
timeout 15 nvidia-smi nvlink -s
printf '\n=== PCI ANCESTORS ===\n'
declare -A seen
field() { local v; v=$(timeout 2 head -c 256 "$1" 2>/dev/null) || v='?'; printf '%s' "${v//$'\n'/ }"; }
while IFS= read -r bdf; do
  bdf=${bdf,,}; bdf=${bdf// /}
  [[ "$bdf" =~ ^[0-9a-f]{8}: ]] && bdf=${bdf:4}
  p=$(readlink -f "/sys/bus/pci/devices/$bdf") || continue
  for ((depth=0; depth<32; depth++)); do
    name=${p##*/}
    if [[ "$name" =~ ^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$ ]] && [[ -z "${seen[$name]:-}" ]]; then
      seen[$name]=1
      printf 'PCI\t%s\t%s' "$name" "$p"
      for key in class numa_node max_link_speed max_link_width current_link_speed current_link_width power/runtime_status; do
        printf '\t'; field "$p/$key"
      done
      printf '\n'
      # Parse only port type/number on the machine. Never upload raw configuration/BAR addresses.
      if [[ "$(field "$p/power/runtime_status")" == active ]]; then
        hex=$(timeout 2 od -An -v -tx1 -N256 "$p/config" 2>/dev/null | tr -d ' \n')
        type='?'; port='?'; declare -A visited=()
        if (( ${#hex} >= 108 )); then
          off=$((16#${hex:104:2}))
          for ((n=0; n<48; n++)); do
            (( off>=64 && off<=252 && off%4==0 && off*2+4<=${#hex} )) || break
            [[ -z "${visited[$off]:-}" ]] || break
            visited[$off]=1; pos=$((off*2)); cap=$((16#${hex:pos:2}))
            if (( cap==16 && pos+32<=${#hex} )); then
              x=$((pos+4)); flags=$((16#${hex:x:2})); type=$(((flags>>4)&15))
              x=$((pos+30)); port=$((16#${hex:x:2})); break
            fi
            x=$((pos+2)); off=$((16#${hex:x:2}))
          done
        fi
        printf 'PORT\t%s\t%s\t%s\n' "$name" "$type" "$port"
      else
        printf 'PORT\t%s\t?\t?\n' "$name"
      fi
    fi
    [[ "$p" == /sys/devices || "$p" == / || -z "$p" ]] && break
    p=${p%/*}
  done
done < <(timeout 15 nvidia-smi --query-gpu=pci.bus_id --format=csv,noheader)
