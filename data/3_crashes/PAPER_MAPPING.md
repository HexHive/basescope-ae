# Paper mapping: open-source UE findings and `tab:bugs_found`

## srsRAN (`SRS/`)

| paper | description | type | PoC file | state |
|---|---|---|---|---|
| S1 | Incorrect assumption about 5G-GUTI ID in *RegistrationAccept* | Type confusion | `1b_guti_type_confusion_s_tmsi_heap_overflow` | 11/44 |
| S10 | Unchecked Algorithm `spare1` for RRC *SecurityModeCommand* | Buffer Overread | `11_buffer_overflow_unchecked_bounds_on_spare_rrc_security_mode_algorithms` | 44/44 |

## OpenAirInterface (`OAI/`)

| paper | description | type | PoC file | state |
|---|---|---|---|---|
| O1 | Incorrect assumption about *RegistrationReject* length | Buffer Overread | - | 6/12 |
| O5 | Incorrect assumption about *DLNASTransport* length | Buffer Overread | `5_incorrect_length_assumption_dl_nas_transport` | 6/12 |
| O6 | Triggering `assert` on *RegistrationAccept* message parsing | Buffer Overread | `6_trigger_assert_on_incorrect_reg_accept_parsing` | 6/12 |
| O7 | Encoding a reply w/ Identity Type 0 | Buffer Overflow | `7_crash_on_5g_empty_identity_type_encode` | 6/12 |
| O9 | Access of empty NAS Payl. in RRC *DLInformationTransfer* | Null-Ptr.-Deref. | `9_npd_on_dl_info_transfer_wo_dedicated_nas_execute_w_baseline_eq_1_env` | 12/12 |
| O10 | Unchecked `RRCReconfig_v1560_IEs` in RRC *Reconfiguration* | Null-Ptr.-Deref. | `10_rrc_reconfiguration_npd` | 12/12 |
| O11 | Constrained write for 6-bit `MeasID` in RRC *Reconfiguration* | Constr. write | `11_index_out_of_bounds_nr_meas_id_to_add_modd_t` | 12/12 |
| O12 | Use-after-free for RRC *UECapabilityRequest* handling | Use-after-free | `12_uaf_in_ue_capab_req_handling` | 12/12 |

## UERANSIM (`UERANSIM/`)

| paper | description | type | PoC file | state |
|---|---|---|---|---|
| U3 | Integer Overflow when parsing *AuthenticationRequest* | Integer Overflow | `3_integer_overflow_eap_code_patched_no_crash` | 101/101 |
| U5 | Out of Bounds Access in 5GSM *PDUSessionEstablishmentReject* | Constrained Read | `5_pdu_session_release_constrained_out_of_bounds` | 18/101 |
| U6 | Unchecked EAP presence in NAS Messages | Null-Ptr.-Deref. | - | N/A |
| U7 | Unexpected missing *SIB1* BarringInfo | Null-Ptr.-Deref. | - | N/A |
| U8 | Buffer overread when parsing *ConfigurationUpdateCommand* | Buffer Overread | - | N/A |
| U9 | Handling *ConfigUpdateCmd* IE *OperatorDefinedAccCatDefinitions* | Buffer Overflow | `9_config_update_cmd_operator_defined_category_def_heap_buffer_overflow` | 101/101 |
| U10 | Invalid arguments to `read_octet` causing out-of-bounds access | Buffer Overread | `10_invalid_args_for_read_octet_patched_no_crash` | 71/101 |
| U11 | Handling NAS IE *OperatorDefinedAccessCategoryDefinitions* | Buffer Overflow | `11_heap_buffer_overflow_nas_ie_operator_defined_access_category_definitions` | 101/101 |
| U12 | Handling NAS SM *PDUSessEstabRequest* vQoS flow parameters | Buffer Overflow | `8_heap_buffer_overflow_nas_sm_pdu_session_estab_vqos_flow_param` | 71/101 |
