# Bitcoin Blockchain Provenance (RegistrarObra)

This directory contains independent prior-art proofs anchored in the **Bitcoin mainnet** via [RegistrarObra](https://registrarobra.com.br) (OpenTimestamps / Merkle root anchoring) for **`merun-bench-c17` (`ZND-33`)**.

> **Version Note (`v1.0` Prior-Art Anchor -> `v1.1` ACM/IEEE/USENIX Edition):** The SHA-256 hashes anchored in Bitcoin Block `#980431` below prove independent prior art for the initial `v1.0` twin preprints and `v1.0.0` source bundle. The repository's `paper/` directory and source code have since been expanded to **`v1.1.0`** with bare-metal Linux dual-silicon measurements, non-parametric inference, Threats to Validity, and ACM/USENIX Artifact Appendix.

## Bitcoin Mainnet Anchor Summary

| Field | Value |
| :--- | :--- |
| **Bitcoin Block** | `#980431` |
| **Block Timestamp** | `2026-12-16 16:11:14 UTC` (`16/12/2026 13:11:14 BRT`) |
| **Block Hash** | `0000000000000000000064c7885363f3b21fab4d062dfe08822c59845a798615` |
| **Bitcoin Transaction (TXID)** | [`649e5a3540511b4a08b392751b2f48c07128f000c3e2c7defbe2efbcd43c861f`](https://mempool.space/tx/649e5a3540511b4a08b392751b2f48c07128f000c3e2c7defbe2efbcd43c861f) |
| **Declared Author / Holder** | `R. Morbeck` (`Merun Labs Ltda · CNPJ 42.879.955/0001-00`) |

## Anchored Artifacts (`v1.0.0` Prior Art)

| Artifact | SHA-256 | Certificates | OpenTimestamps Proof |
| :--- | :--- | :--- | :--- |
| `ZND-33_MerunBench_v1_Single_Header_C17_EN.pdf` *(v1.0 EN)* | `ef43257f23f5ac4cdf10bc8f030d21cd27ffba48846d92d0481fc8707fea06e9` | [`paper-en/`](paper-en/) (8 languages: `pt-BR`, `en`, `es`, `fr`, `it`, `de`, `zh-CN`, `ja`) | [`ots/prova-blockchain-arquivo-F62C3DFE.ots`](ots/prova-blockchain-arquivo-F62C3DFE.ots) |
| `ZND-33_MerunBench_v1_Single_Header_C17_PT-BR.pdf` *(v1.0 PT-BR)* | `c15155777f56c13f416eecf8e2b20eec7c653f6bbdf3441f7f934cf74108eb7b` | [`paper-pt-br/`](paper-pt-br/) (8 languages: `pt-BR`, `en`, `es`, `fr`, `it`, `de`, `zh-CN`, `ja`) | [`ots/prova-blockchain-arquivo-ACFE91DF.ots`](ots/prova-blockchain-arquivo-ACFE91DF.ots) |
| `ZND-33_merun-bench-c17_v1.0.0.zip` *(v1.0.0 source archive)* | `6e08a50d143fb2105bc4a675d23c26e85fbe0880a4a184c6a2f5586e13b1e14e` | [`source-v1.0.0/`](source-v1.0.0/) (`en`) | [`ots/prova-blockchain-arquivo-7D6FA9C4.ots`](ots/prova-blockchain-arquivo-7D6FA9C4.ots) |

## Independent Verification (Zero Third-Party Trust Required)

### 1. Verify Online
- **Bitcoin Explorer (TX):** https://mempool.space/tx/649e5a3540511b4a08b392751b2f48c07128f000c3e2c7defbe2efbcd43c861f
- **Bitcoin Explorer (Block):** https://mempool.space/block/0000000000000000000064c7885363f3b21fab4d062dfe08822c59845a798615
- **RegistrarObra Public Portal:**
  - Paper EN: https://registrarobra.com.br/verificar?hash=ef43257f23f5ac4cdf10bc8f030d21cd27ffba48846d92d0481fc8707fea06e9
  - Paper PT-BR: https://registrarobra.com.br/verificar?hash=c15155777f56c13f416eecf8e2b20eec7c653f6bbdf3441f7f934cf74108eb7b
  - Source `v1.0.0`: https://registrarobra.com.br/verificar?hash=6e08a50d143fb2105bc4a675d23c26e85fbe0880a4a184c6a2f5586e13b1e14e

### 2. Verify Independently via OpenTimestamps (`ots`)
```bash
# Requires opentimestamps-client (`pip install opentimestamps-client`)
ots verify proof/registrarobra/ots/prova-blockchain-arquivo-F62C3DFE.ots -f /tmp/v10_anchored.pdf  # extract v1.0 via: git show ecf33e1:paper/ZND-33_MerunBench_v1_Single_Header_C17_EN.pdf
ots verify proof/registrarobra/ots/prova-blockchain-arquivo-ACFE91DF.ots -f /tmp/v10_anchored.pdf  # extract v1.0 via: git show ecf33e1:paper/ZND-33_MerunBench_v1_Single_Header_C17_PT-BR.pdf
```

> **Version Provenance Note (`v1.0` Anchor vs. `v1.2` PDFs):** The SHA-256 digests and OpenTimestamps (`.ots`) proofs in this directory anchor the **initial `v1.0` release** prior to subsequent `v1.1`/`v1.2` academic revisions. To verify the `.ots` proofs against the exact anchored `v1.0` bytes, extract the `v1.0` file via `git show ecf33e1:paper/<file>.pdf > /tmp/v10.pdf` (when present in repository history) or use the original `v1.0` Zenodo archival zip rather than passing the revised `v1.2` PDF in `paper/`.
