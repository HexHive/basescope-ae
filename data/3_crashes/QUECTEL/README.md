# UDX710 findings (Quectel RM500U-CNV)

Firmware `ubi_modem.out`, stock image md5 `dd0215b967ff863597e76c72755b4ee5`.
Over-the-air rig: srsRAN gNB, qcore 5G core, bladeRF, PLMN 00103, band n78, ARFCN 622000.
Paper IDs: `VULN_MAPPING.md`, `vuln_ids.json`.

| # | site | class | key | writeup |
|---|---|---|---|---|
| 01 | `FUN_901b968c` | OOB read | none | `01_bitreader_oob_FUN_901b968c.md` |
| 02 | `osa_threadx_mem_mgr.c:267` | NULL memcpy | none | `02_nas_nullcpy_osa_mem_cpy.md` |
| 03 | `nrcon_mcg.c:3659` | buffer overrun | none | `03_nascontainer_nrcon_mcg_3659.md` |
| 04 | `ngmm_cag_info_dealloc` | data abort | NAS | `04_cagfree_ngmm_cag_info_dealloc.md` |
| 05 | `nr_hal.c:1278` | assert | AS | `05_nia1_nr_hal_1278.md` |
| 06 | `nrrc_connctrl.c:1611` | assert | AS | `06_connctrl_nrrc_connctrl_1611.md` |
| 07 | `nr_sec_al.c:354` | unsigned underflow | AS | `07_secal_nr_sec_al_354.md` |
| 08 | `nr_pdcp_tx.c:2233` | control-plane DoS | AS | `08_pdcptx_nr_pdcp_tx_2233.md` |
| 09 | `get_mem_for_msg`, `osa_threadx_buff_mgr.c:1035` | length overflow | AS | `09_ccresp_counter_check_overflow.md` |
| 10 | `ngmm_odac_defs_per_plmn_struct_unpack` | heap overflow | NAS | `10_odac_heap_overflow.md` |
| 11 | `nrcon_mcg.c:3572` | assert | none | `11_plmnassert_nrcon_mcg_3572.md` |
| 12 | `mm_set_regn_stat_ext_ecc_info` | OOB heap read | NAS | `12_regaccept_7a_buffmgr_1035.md`, `12c_assmc_vector.md` |

Over the air, one finding at a time:

```sh
scripts/build_patched_srsran.sh patches/<NN>-<slug>.patch
scripts/repro.sh <NN>_<slug>.env
```

    NN_<slug>.md / .env   writeup and harness environment per finding
    patches/              one patch per finding
    scripts/              build and replay scripts
    evidence/             baseband logs of each crash
