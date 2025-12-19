# Merged project: kubelet CSR abuse + crypto-mining simulation

This directory is a **single merged project** built from two source projects:

- **csr**: `kubelet_csr_abuse_case_v3_patch`
- **attack**: `aks_crypto_mining_case_v3_final`

All stage scripts are preserved (renamed), stage folders with the same name are merged, and config files are consolidated into one set.

## Action / script naming

All `stages/<stage>/(benign|malicious)/*.sh` scripts were renamed to a uniform format:

```
i-j-z-x.sh
```

Where:

- `i` = stage index (see table below)
- `j` = 0 for `benign`, 1 for `malicious`
- `z` = 1 for scripts originating from the **csr** zip, 2 for scripts originating from the **attack** zip
- `x` = per-(stage, kind, zip) sequence number (0,1,2...) when there are multiple scripts

### Stage index mapping (i)

| i | stage folder |
|---:|---|
| 1 | initial_access |
| 2 | discovery |
| 3 | execution |
| 4 | credential_access |
| 5 | impact |
| 6 | _node_scripts |

## Important files

- `manifest.yaml`: merged action inventory by stage/kind (used by `orchestrator.sh`)
- `sequence.yaml`: merged ordered timeline (used by `orchestrator_mixed.sh`)
- `action_map.json`: maps renamed action IDs -> original action IDs (used by `lib/verify.sh`)

## Running

```bash
./setup.sh
./orchestrator_mixed.sh
```

Or run only benign / malicious chains:

```bash
./orchestrator.sh --kind benign
./orchestrator.sh --kind malicious
```

### Safety gates

Some actions are intentionally gated:

```bash
export ALLOW_SENSITIVE=1        # allow listing secrets across namespaces
export ENABLE_MINER_PAYLOAD=1   # only for isolated labs; default uses stress (no real miner)
```

### Attacker token

`setup.sh` prints a Dashboard token for lab simulation; you can export it:

```bash
export ATTACK_TOKEN='...'
```

## Notes about stages/_node_scripts

`stages/_node_scripts/*/*.sh` are scripts intended to run **inside the worker node container** and are invoked via `node_exec` by CSR-related stages. They are preserved and renamed with the same scheme (`i=6`), but they are **not** listed in `manifest.yaml` or `sequence.yaml` by default.
