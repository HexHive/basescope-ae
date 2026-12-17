from enum import IntEnum
import json
from typing import Tuple
from pycrate_asn1dir.RRCLTE import EUTRA_RRC_Definitions

import sys

sys.path.insert(0, "./src")

from context.lteue import LTEContext


class LTERRCChannel(IntEnum):
    # LTE uses different logical channels:
    BCCH_BCH = 0
    BCCH_DL_SCH = 1
    MCCH = 2  # Added for LTE multicast
    PCCH = 3
    DL_CCCH = 4
    DL_DCCH = 5
    UL_CCCH = 6
    UL_DCCH = 7


##############################################################################################
# DL-CCCH-MessageType ::= CHOICE {
#    c1 CHOICE {
#       rrcConnectionReestablishment RRCConnectionReestablishment,
#       rrcConnectionReestablishmentReject RRCConnectionReestablishmentReject,
#       rrcConnectionReject RRCConnectionReject,
#       rrcConnectionSetup RRCConnectionSetup
#       },
#    messageClassExtension CHOICE {
#       c2 CHOICE {
#          rrcEarlyDataComplete-r15 RRCEarlyDataComplete-r15,
#          spare3 NULL, spare2 NULL, spare1 NULL
#          },
#       messageClassExtensionFuture-r15 SEQUENCE {}
#       }
# }
##############################################################################################


def gen_rrc_reestablishment(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.DL_CCCH_Message

    rrc_reestablishment = {
        "message": {
            "c1": {
                "rrcConnectionReestablishment": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "c1": {
                            "rrcConnectionReestablishment-r8": {
                                "radioResourceConfigDedicated": {
                                    "srb-ToAddModList": [
                                        {
                                            "srb-Identity": 1,
                                            "rlc-Config": {"defaultValue": None},
                                            "logicalChannelConfig": {
                                                "defaultValue": None
                                            },
                                        }
                                    ]
                                },
                                "nextHopChainingCount": ue.nas_context.ncc,
                            }
                        }
                    },
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_reestablishment))
    return rrc_msg.to_uper()


def gen_rrc_reestablishment_reject(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.DL_CCCH_Message

    rrc_reestablishment_reject = {
        "message": {
            "c1": {
                "rrcConnectionReestablishmentReject": {
                    "criticalExtensions": {
                        "rrcConnectionReestablishmentReject-r8": {},
                    }
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_reestablishment_reject))
    return rrc_msg.to_uper()


def gen_rrc_connection_reject(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.DL_CCCH_Message

    rrc_connection_reject = {
        "message": {
            "c1": {
                "rrcConnectionReject": {
                    "criticalExtensions": {
                        "c1": {"rrcConnectionReject-r8": {"waitTime": 1}}
                    }
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_connection_reject))
    return rrc_msg.to_uper()


def gen_rrc_connection_setup(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.DL_CCCH_Message

    rrc_json = {
        "message": {
            "c1": {
                "rrcConnectionSetup": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "c1": {
                            "rrcConnectionSetup-r8": {
                                "radioResourceConfigDedicated": {
                                    "srb-ToAddModList": [
                                        {
                                            "srb-Identity": 1,
                                            "rlc-Config": {"defaultValue": None},
                                            "logicalChannelConfig": {
                                                "defaultValue": None
                                            },
                                        }
                                    ]
                                },
                            }
                        }
                    },
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


def gen_rrc_early_data_complete(ue: LTEContext, payl: bytes = b""):
    rrc_msg = EUTRA_RRC_Definitions.DL_CCCH_Message

    rrc_json = {
        "message": {
            "messageClassExtension": {
                "c2": {
                    "rrcEarlyDataComplete-r15": {
                        "criticalExtensions": {
                            "rrcEarlyDataComplete-r15": {
                                "dedicatedInfoNAS-r15": payl.hex(),
                                "extendedWaitTime-r15": 1,
                            }
                        }
                    }
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


############################################################
# BCCH-BCH-Message ::= SEQUENCE {
#    message BCCH-BCH-MessageType
# }
# BCCH-BCH-MessageType ::= MasterInformationBlock
############################################################


def gen_rrc_bcch_masterinformationblock(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.BCCH_BCH_Message

    rrc_json = {
        "message": {
            "dl-Bandwidth": "n6",
            "phich-Config": {"phich-Duration": "normal", "phich-Resource": "half"},
            "systemFrameNumber": "00",
            "schedulingInfoSIB1-BR-r13": 0,
            "systemInfoUnchanged-BR-r15": True,
            "partEARFCN-17": {
                "spare": "00",
                "earfcn-LSB": "00",
            },
            "spare": "0",
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


######################################################################
# BCCH-BCH-Message-MBMS::= SEQUENCE {
#    message BCCH-BCH-MessageType-MBMS-r14
# }
# BCCH-BCH-MessageType-MBMS-r14 ::= MasterInformationBlock-MBMS-r14
######################################################################


def gen_rrc_bcch_mbms(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.BCCH_BCH_Message_MBMS

    rrc_json = {
        "message": {
            "dl-Bandwidth-MBMS-r14": "n6",
            "systemFrameNumber-r14": "000000",
            "additionalNonMBSFNSubframes-r14": 0,
            "semiStaticCFI-MBMS-r16": 0,
            "spare": "00000000000",
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


######################################################################
# BCCH-DL-SCH-Message ::= SEQUENCE {
#    message BCCH-DL-SCH-MessageType
# }
# BCCH-DL-SCH-MessageType ::= CHOICE {
#    c1 CHOICE {
#       systemInformation SystemInformation,
#       systemInformationBlockType1 SystemInformationBlockType1
#       },
#    messageClassExtension SEQUENCE {}
# }
######################################################################


def sib1(ue: LTEContext):
    return {
        "cellAccessRelatedInfo": {
            "plmn-IdentityList": [
                {
                    "plmn-Identity": {
                        "mcc": list(map(int, list(ue.rrc_context.static.mcc))),
                        "mnc": list(map(int, list(ue.rrc_context.static.mnc))),
                    },
                    # Must be notReserved, as UE is usually not an operator
                    "cellReservedForOperatorUse": "notReserved",
                },
            ],
            "trackingAreaCode": str(ue.rrc_context.static.tac).zfill(6),
            "cellIdentity": ue.rrc_context.static.lte_cell_identity,
            # Important, otherwise the UE will not consider it
            "cellBarred": "notBarred",
            "intraFreqReselection": "allowed",
            "csg-Indication": True,
        },
        "cellSelectionInfo": {"q-RxLevMin": -70, "q-RxLevMinOffset": 1},
        "p-Max": 33,
        "freqBandIndicator": 32,
        "schedulingInfoList": [
            {
                "si-Periodicity": "rf8",
                "sib-MappingInfo": ["sibType3", "sibType10"],
            }
        ],
        "tdd-Config": {"subframeAssignment": "sa0", "specialSubframePatterns": "ssp0"},
        "si-WindowLength": "ms1",
        "systemInfoValueTag": 0,
    }


def gen_rrc_bcch_dl_sch_systeminformationblock(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.BCCH_DL_SCH_Message

    rrc_json = {
        "message": {
            "c1": {
                "systemInformation": {
                    "criticalExtensions": {
                        "systemInformation-r8": {
                            "sib-TypeAndInfo": [
                                {
                                    # More sibs can be added here by our fuzzer
                                    "sib10": {
                                        "messageIdentifier": "AAAA",
                                        "serialNumber": "BBBB",
                                        "warningType": "CCCC",
                                    }
                                }
                            ]
                        }
                    }
                }
            },
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


def gen_rrc_bcch_dl_sch_sib1(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.BCCH_DL_SCH_Message
    sib1_msg = EUTRA_RRC_Definitions.SystemInformationBlockType1
    sib1_msg.from_json(json.dumps(sib1(ue)))

    rrc_json = {
        "message": {
            "c1": {"systemInformationBlockType1": sib1(ue)},
        },
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


def gen_rrc_bcch_dl_sch_sib2(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.BCCH_DL_SCH_Message

    rrc_json = {
        "message": {
            "c1": {
                "systemInformation": {
                    "criticalExtensions": {
                        "systemInformation-r8": {
                            "sib-TypeAndInfo": [
                                {
                                    # More sibs can be added here by our fuzzer
                                    "sib2": {
                                        "radioResourceConfigCommon": {
                                            "rach-ConfigCommon": {
                                                "preambleInfo": {
                                                    "numberOfRA-Preambles": "n4",
                                                    "preamblesGroupAConfig": {
                                                        "sizeOfRA-PreamblesGroupA": "n4",
                                                        "messageSizeGroupA": "b56",
                                                        "messagePowerOffsetGroupB": "dB0",
                                                    },
                                                },
                                                "powerRampingParameters": {
                                                    "powerRampingStep": "dB0",
                                                    "preambleInitialReceivedTargetPower": "dBm-100",
                                                },
                                                "ra-SupervisionInfo": {
                                                    "preambleTransMax": "n3",
                                                    "ra-ResponseWindowSize": "sf2",
                                                    "mac-ContentionResolutionTimer": "sf8",
                                                },
                                                "maxHARQ-Msg3Tx": 1,
                                            },
                                            "bcch-Config": {
                                                "modificationPeriodCoeff": "n2",
                                            },
                                            "pcch-Config": {
                                                "defaultPagingCycle": "rf32",
                                                "nB": "oneT",
                                            },
                                            "prach-Config": {
                                                "rootSequenceIndex": 0,
                                                "prach-ConfigInfo": {
                                                    "prach-ConfigIndex": 0,
                                                    "highSpeedFlag": False,
                                                    "zeroCorrelationZoneConfig": 0,
                                                    "prach-FreqOffset": 0,
                                                },
                                            },
                                            "pdsch-ConfigCommon": {
                                                "referenceSignalPower": -60,
                                                "p-b": 0,
                                            },
                                            "pusch-ConfigCommon": {
                                                "pusch-ConfigBasic": {
                                                    "n-SB": 1,
                                                    "hoppingMode": "interSubFrame",
                                                    "pusch-HoppingOffset": 0,
                                                    "enable64QAM": False,
                                                },
                                                "ul-ReferenceSignalsPUSCH": {
                                                    "groupHoppingEnabled": False,
                                                    "groupAssignmentPUSCH": 0,
                                                    "sequenceHoppingEnabled": False,
                                                    "cyclicShift": 0,
                                                },
                                            },
                                            "pucch-ConfigCommon": {
                                                "deltaPUCCH-Shift": "ds1",
                                                "nRB-CQI": 0,
                                                "nCS-AN": 0,
                                                "n1PUCCH-AN": 0,
                                            },
                                            "soundingRS-UL-ConfigCommon": {
                                                "setup": {
                                                    "srs-BandwidthConfig": "bw0",
                                                    "srs-SubframeConfig": "sc0",
                                                    "ackNackSRS-SimultaneousTransmission": True,
                                                    "srs-MaxUpPts": "true",
                                                }
                                            },
                                            "uplinkPowerControlCommon": {
                                                "p0-NominalPUSCH": -70,
                                                "alpha": "al0",
                                                "p0-NominalPUCCH": -96,
                                                "deltaFList-PUCCH": {
                                                    "deltaF-PUCCH-Format1": "deltaF0",
                                                    "deltaF-PUCCH-Format1b": "deltaF1",
                                                    "deltaF-PUCCH-Format2": "deltaF0",
                                                    "deltaF-PUCCH-Format2a": "deltaF0",
                                                    "deltaF-PUCCH-Format2b": "deltaF0",
                                                },
                                                "deltaPreambleMsg3": 0,
                                            },
                                            "ul-CyclicPrefixLength": "len1",
                                        },
                                        "ue-TimersAndConstants": {
                                            "t300": "ms100",
                                            "t301": "ms100",
                                            "t310": "ms100",
                                            "n310": "n1",
                                            "t311": "ms1000",
                                            "n311": "n1",
                                        },
                                        "freqInfo": {
                                            "ul-CarrierFreq": 0,
                                            "ul-Bandwidth": "n6",
                                            "additionalSpectrumEmission": 1,
                                        },
                                        "timeAlignmentTimerCommon": "sf500",
                                    }
                                }
                            ]
                        }
                    }
                }
            },
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()

def gen_rrc_bcch_dl_sch_sib3(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.BCCH_DL_SCH_Message

    rrc_json = {
        "message": {
            "c1": {
                "systemInformation": {
                    "criticalExtensions": {
                        "systemInformation-r8": {
                            "sib-TypeAndInfo": [
                                {
                                    "sib3": {
                                        "cellReselectionInfoCommon": {
                                            "q-Hyst": "dB0",
                                            "speedStateReselectionPars": {
                                                "mobilityStateParameters": {
                                                    "t-Evaluation": "s180",
                                                    "t-HystNormal": "s180",
                                                    "n-CellChangeMedium": 1,
                                                    "n-CellChangeHigh": 16
                                                },
                                                "q-HystSF": {
                                                    "sf-Medium": "dB0",
                                                    "sf-High": "dB0"
                                                }
                                            }
                                        },
                                        "cellReselectionServingFreqInfo": {
                                            "s-NonIntraSearch": 0,
                                            "threshServingLow": 0,
                                            "cellReselectionPriority": 0
                                        },
                                        "intraFreqCellReselectionInfo": {
                                            "q-RxLevMin": -70,
                                            "p-Max": 23,
                                            "s-IntraSearch": 0,
                                            "allowedMeasBandwidth": "mbw6",
                                            "presenceAntennaPort1": False,
                                            "neighCellConfig": "00",
                                            "t-ReselectionEUTRA": 1
                                        }
                                    }
                                }
                            ]
                        }
                    }
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()

#########################################################################
# MCCH-Message ::= SEQUENCE {
#    message MCCH-MessageType
# }

# MCCH-MessageType ::= CHOICE {
#    c1 CHOICE {
#       mbsfnAreaConfiguration-r9 MBSFNAreaConfiguration-r9
#       },
#    later CHOICE {
#       c2 CHOICE{
#          mbmsCountingRequest-r10 MBMSCountingRequest-r10
#          },
#       messageClassExtension SEQUENCE {}
#       }
# }
#########################################################################


def gen_rrc_mcch_mbsfnAreaConfiguration(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.MCCH_Message

    rrc_json = {
        "message": {
            "c1": {
                "mbsfnAreaConfiguration-r9": {
                    "commonSF-Alloc-r9": [
                        {
                            "radioframeAllocationPeriod": "n1",
                            "radioframeAllocationOffset": 0,
                            "subframeAllocation": {"oneFrame": "0010"},
                        }
                    ],
                    "commonSF-AllocPeriod-r9": "rf4",
                    "pmch-InfoList-r9": [],
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


######################################################################
# PCCH-Message ::= SEQUENCE {
#    message PCCH-MessageType
# }
# PCCH-MessageType ::= CHOICE {
#    c1 CHOICE {
#       paging Paging
#       },
#    messageClassExtension SEQUENCE {}
# }
######################################################################


def gen_rrc_pcch_paging(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.PCCH_Message

    rrc_json = {
        "message": {
            "c1": {
                "paging": {
                    "pagingRecordList": [
                        {
                            "ue-Identity": {
                                "s-TMSI": {
                                    "mmec": format(
                                        (ue.rrc_context.ue_identity[0] >> 32) & 0xFF,
                                        "x",
                                    ),
                                    "m-TMSI": format(
                                        ue.rrc_context.ue_identity[0] & 0xFFFFFFFF, "x"
                                    ),
                                }
                            },
                            # Packet switched / circuit switched (VoLTE)
                            "cn-Domain": "ps",
                        }
                    ]
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


##############################################
# DL-DCCH-Message ::= SEQUENCE {
#    message DL-DCCH-MessageType
# }

# DL-DCCH-MessageType ::= CHOICE {
#    c1 CHOICE {
#       csfbParametersResponseCDMA2000 CSFBParametersResponseCDMA2000,
#       dlInformationTransfer DLInformationTransfer,
#       handoverFromEUTRAPreparationRequest HandoverFromEUTRAPreparationRequest,
#       mobilityFromEUTRACommand MobilityFromEUTRACommand,
#       rrcConnectionReconfiguration RRCConnectionReconfiguration,
#       rrcConnectionRelease RRCConnectionRelease,
#       securityModeCommand SecurityModeCommand,
#       ueCapabilityEnquiry UECapabilityEnquiry,
#       counterCheck CounterCheck,
#       ueInformationRequest-r9 UEInformationRequest-r9,
#       loggedMeasurementConfiguration-r10 LoggedMeasurementConfiguration-r10,
#       rnReconfiguration-r10 RNReconfiguration-r10,
#       rrcConnectionResume-r13 RRCConnectionResume-r13,
#       dlDedicatedMessageSegment-r16 DLDedicatedMessageSegment-r16,
#       spare2 NULL, spare1 NULL
#       },
#    messageClassExtension SEQUENCE {}
# }
##############################################


def gen_rrc_dl_dcch_csfbParametersResponseCDMA2000(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.DL_DCCH_Message

    rrc_json = {
        "message": {
            "c1": {
                "csfbParametersResponseCDMA2000": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "csfbParametersResponseCDMA2000-r8": {
                            # For inter RAT handover (LTE -> CDMA2000, but that's out of scope)
                            "rand": ue.nas_context.rand.hex(),  # Not for nas, but why not
                            "mobilityParameters": "AABBCCDD",
                        }
                    },
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


def gen_rrc_dl_dcch_dlInformationTransfer(ue: LTEContext, nas_pdu: bytes):
    rrc_msg = EUTRA_RRC_Definitions.DL_DCCH_Message

    rrc_json = {
        "message": {
            "c1": {
                "dlInformationTransfer": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "c1": {
                            "dlInformationTransfer-r8": {
                                "dedicatedInfoType": {"dedicatedInfoNAS": nas_pdu.hex()}
                            }
                        }
                    },
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


def gen_rrc_dl_dcch_handoverFromEUTRAPreparationRequest(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.DL_DCCH_Message

    rrc_json = {
        "message": {
            "c1": {
                "handoverFromEUTRAPreparationRequest": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "c1": {
                            "handoverFromEUTRAPreparationRequest-r8": {
                                "cdma2000-Type": "type1XRTT",
                                # Like above, for seeding the new context with CDMA2000
                                "rand": ue.nas_context.rand.hex(),
                            }
                        }
                    },
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


def gen_rrc_dl_dcch_mobilityFromEUTRACommand(ue: LTEContext, payl: bytes = b""):
    rrc_msg = EUTRA_RRC_Definitions.DL_DCCH_Message

    rrc_json = {
        "message": {
            "c1": {
                "mobilityFromEUTRACommand": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "c1": {
                            "mobilityFromEUTRACommand-r8": {
                                "cs-FallbackIndicator": True,
                                "purpose": {
                                    "handover": {
                                        "targetRAT-Type": "utra",
                                        "targetRAT-MessageContainer": payl.hex(),
                                        "nas-SecurityParamFromEUTRA": "AA",
                                    }
                                },
                            }
                        }
                    },
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


def gen_rrc_dl_dcch_rrcConnectionReconfiguration(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.DL_DCCH_Message

    rrc_json = {
        "message": {
            "c1": {
                "rrcConnectionReconfiguration": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "c1": {
                            "rrcConnectionReconfiguration-r8": {
                                "mobilityControlInfo": {
                                    "targetPhysCellId": 1,
                                    "carrierFreq": {
                                        "dl-CarrierFreq": 3350,  # Band 7 DL EARFCN (2.6 GHz band)
                                        "ul-CarrierFreq": 21350,  # Band 7 UL EARFCN (2.5 GHz band)
                                    },
                                    "t304": "ms50",
                                    "newUE-Identity": format(
                                        ue.rrc_context.static.c_rnti, "x"
                                    ),
                                    "radioResourceConfigCommon": {
                                        "prach-Config": {
                                            "rootSequenceIndex": 0,
                                            "prach-ConfigInfo": {
                                                "prach-ConfigIndex": 0,
                                                "highSpeedFlag": True,
                                                "zeroCorrelationZoneConfig": 0,
                                                "prach-FreqOffset": 0,
                                            },
                                        },
                                        "pusch-ConfigCommon": {
                                            "pusch-ConfigBasic": {
                                                "n-SB": 1,
                                                "hoppingMode": "intraAndInterSubFrame",
                                                "pusch-HoppingOffset": 0,
                                                "enable64QAM": False,
                                            },
                                            "ul-ReferenceSignalsPUSCH": {
                                                "groupHoppingEnabled": True,
                                                "groupAssignmentPUSCH": 0,
                                                "sequenceHoppingEnabled": True,
                                                "cyclicShift": 0,
                                            },
                                        },
                                        "ul-CyclicPrefixLength": "len1",
                                    },
                                },
                                "securityConfigHO": {
                                    "handoverType": {
                                        "intraLTE": {
                                            "securityAlgorithmConfig": {
                                                "cipheringAlgorithm": "eea"
                                                + str(
                                                    ue.nas_context.selected_security_ciph_algo
                                                ),
                                                "integrityProtAlgorithm": "eia"
                                                + str(
                                                    max(
                                                        ue.nas_context.selected_security_int_algo,
                                                        1,
                                                    )
                                                ),
                                            },
                                            "keyChangeIndicator": False,
                                            "nextHopChainingCount": ue.nas_context.ncc,
                                        }
                                    }
                                },
                            }
                        }
                    },
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


def gen_rrc_dl_dcch_rrcConnectionRelease(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.DL_DCCH_Message

    rrc_json = {
        "message": {
            "c1": {
                "rrcConnectionRelease": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "c1": {
                            "rrcConnectionRelease-r8": {
                                "releaseCause": "other",
                                "redirectedCarrierInfo": {"eutra": 1},
                                "idleModeMobilityControlInfo": {
                                    "freqPriorityListEUTRA": [
                                        {"carrierFreq": 1, "cellReselectionPriority": 1}
                                    ]
                                },
                            }
                        }
                    },
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


def gen_rrc_dl_dcch_securityModeCommand(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.DL_DCCH_Message

    rrc_json = {
        "message": {
            "c1": {
                "securityModeCommand": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "c1": {
                            "securityModeCommand-r8": {
                                "securityConfigSMC": {
                                    "securityAlgorithmConfig": {
                                        "cipheringAlgorithm": "eea"
                                        + str(
                                            ue.nas_context.selected_security_ciph_algo
                                        ),
                                        "integrityProtAlgorithm": "eia"
                                        + str(
                                            max(
                                                ue.nas_context.selected_security_int_algo,
                                                1,
                                            )  # No eia0 available for AS
                                        ),
                                    }
                                }
                            }
                        }
                    },
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


def gen_rrc_dl_dcch_ueCapabilityEnquiry(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.DL_DCCH_Message

    rrc_json = {
        "message": {
            "c1": {
                "ueCapabilityEnquiry": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "c1": {
                            "ueCapabilityEnquiry-r8": {
                                "ue-CapabilityRequest": [
                                    "eutra",
                                    "utra",
                                    "geran-cs",
                                    "geran-ps",
                                    "cdma2000-1XRTT",
                                    "nr",
                                    "eutra-nr",
                                ]
                            }
                        }
                    },
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


def gen_rrc_dl_dcch_counterCheck(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.DL_DCCH_Message

    rrc_json = {
        "message": {
            "c1": {
                "counterCheck": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "c1": {
                            "counterCheck-r8": {
                                "drb-CountMSB-InfoList": [
                                    {
                                        "drb-Identity": 1,
                                        "countMSB-Uplink": 3,
                                        "countMSB-Downlink": 3,
                                    }
                                ]
                            }
                        }
                    },
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


def gen_rrc_dl_dcch_ueInformationRequest(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.DL_DCCH_Message

    rrc_json = {
        "message": {
            "c1": {
                "ueInformationRequest-r9": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "c1": {
                            "ueInformationRequest-r9": {
                                "rach-ReportReq-r9": True,
                                "rlf-ReportReq-r9": True,
                            }
                        }
                    },
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


def gen_rrc_dl_dcch_loggedMeasurementConfiguration(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.DL_DCCH_Message

    rrc_json = {
        "message": {
            "c1": {
                "loggedMeasurementConfiguration-r10": {
                    "criticalExtensions": {
                        "c1": {
                            "loggedMeasurementConfiguration-r10": {
                                "traceReference-r10": {
                                    "plmn-Identity-r10": {
                                        "mcc": list(
                                            map(int, list(ue.rrc_context.static.mcc))
                                        ),
                                        "mnc": list(
                                            map(int, list(ue.rrc_context.static.mnc))
                                        ),
                                    },
                                    "traceId-r10": "000001",
                                },
                                "traceRecordingSessionRef-r10": "0001",
                                "tce-Id-r10": "01",
                                "absoluteTimeInfo-r10": "000000000000000000000000000000000000000000000000",
                                "areaConfiguration-r10": {
                                    "cellGlobalIdList-r10": [
                                        {
                                            "plmn-Identity": {
                                                "mcc": list(
                                                    map(
                                                        int,
                                                        list(ue.rrc_context.static.mcc),
                                                    )
                                                ),
                                                "mnc": list(
                                                    map(
                                                        int,
                                                        list(ue.rrc_context.static.mnc),
                                                    )
                                                ),
                                            },
                                            "cellIdentity": ue.rrc_context.static.lte_cell_identity,
                                        }
                                    ]
                                },
                                "loggingDuration-r10": "min10",
                                "loggingInterval-r10": "ms1280",
                            }
                        }
                    },
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


def gen_rrc_dl_dcch_rnReconfiguration(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.DL_DCCH_Message
    sib1_msg = EUTRA_RRC_Definitions.SystemInformationBlockType1
    sib1_msg.from_json(json.dumps(sib1(ue)))

    rrc_json = {
        "message": {
            "c1": {
                "rnReconfiguration-r10": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "c1": {
                            "rnReconfiguration-r10": {
                                "rn-SystemInfo-r10": {
                                    "systemInformationBlockType1-r10": sib1_msg.to_uper().hex(),
                                }
                            }
                        }
                    },
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


def gen_rrc_dl_dcch_rrcConnectionResume(ue: LTEContext):
    rrc_msg = EUTRA_RRC_Definitions.DL_DCCH_Message

    rrc_json = {
        "message": {
            "c1": {
                "rrcConnectionResume-r13": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "c1": {
                            "rrcConnectionResume-r13": {
                                "radioResourceConfigDedicated-r13": {
                                    "srb-ToAddModList": [
                                        {
                                            "srb-Identity": 1,
                                            "rlc-Config": {"defaultValue": None},
                                            "logicalChannelConfig": {
                                                "defaultValue": None
                                            },
                                        }
                                    ]
                                },
                                "nextHopChainingCount-r13": ue.nas_context.ncc,
                                "drb-ContinueROHC-r13": "true",
                            }
                        }
                    },
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


def gen_rrc_dl_dcch_dlDedicatedMessageSegment(ue: LTEContext, payl: bytes = b""):
    rrc_msg = EUTRA_RRC_Definitions.DL_DCCH_Message

    rrc_json = {
        "message": {
            "c1": {
                "dlDedicatedMessageSegment-r16": {
                    "criticalExtensions": {
                        "dlDedicatedMessageSegment-r16": {
                            "segmentNumber-r16": 0,  # NOTE has segment counter -- might be interesting (0..4)
                            "rrc-MessageSegmentContainer-r16": payl.hex(),
                            "rrc-MessageSegmentType-r16": "notLastSegment",  # MF bit
                        }
                    }
                }
            }
        }
    }

    rrc_msg.from_json(json.dumps(rrc_json))
    return rrc_msg.to_uper()


def test():
    ue = LTEContext()  # Create a context object

    # Test all message types using the gen_rrc wrapper
    msg_types = [
        "Reestablishment",
        "ReestablishmentReject",
        "ConnectionReject",
        "ConnectionSetup",
        "EarlyDataComplete",
        "MIB",
        "MBMS",
        "SystemInformationBlock",
        "SIB1",
        "SIB2",
        "SIB3",
        "MBSFNAreaConfiguration",
        "Paging",
        "CSFBParametersResponseCDMA2000",
        "InformationTransfer",
        "HandoverFromEUTRAPreparationRequest",
        "MobilityFromEUTRACommand",
        "ConnectionReconfiguration",
        "ConnectionRelease",
        "SecurityModeCommand",
        "CapabilityEnquiry",
        "CounterCheck",
        "InformationRequest",
        "LoggedMeasurementConfiguration",
        "RNReconfiguration",
        "ConnectionResume",
        "DedicatedMessageSegment",
    ]

    for msg_type in msg_types:
        try:
            if msg_type in [
                "EarlyDataComplete",
                "DLInformationTransfer",
                "DedicatedMessageSegment",
            ]:
                msg_bytes, channel = gen_rrc(ue, msg_type, b"test_payload")
            else:
                msg_bytes, channel = gen_rrc(ue, msg_type)

            print(
                f"{msg_type}: {msg_bytes.hex()}, Channel: {LTERRCChannel(channel).name}"
            )
        except Exception as e:
            print(f"Error generating {msg_type}: {str(e)}")


def gen_rrc(ue: LTEContext, msg_type: str, payl: bytes = b"") -> Tuple[bytes, int]:
    if msg_type == "Reestablishment":
        return gen_rrc_reestablishment(ue), LTERRCChannel.DL_CCCH
    elif msg_type == "ReestablishmentReject":
        return gen_rrc_reestablishment_reject(ue), LTERRCChannel.DL_CCCH
    elif msg_type == "ConnectionReject":
        return gen_rrc_connection_reject(ue), LTERRCChannel.DL_CCCH
    elif msg_type == "ConnectionSetup":
        return gen_rrc_connection_setup(ue), LTERRCChannel.DL_CCCH
    elif msg_type == "EarlyDataComplete":
        return gen_rrc_early_data_complete(ue, payl), LTERRCChannel.DL_CCCH
    elif msg_type == "MIB":
        return gen_rrc_bcch_masterinformationblock(ue), LTERRCChannel.BCCH_BCH
    elif msg_type == "MBMS":
        return gen_rrc_bcch_mbms(ue), LTERRCChannel.BCCH_BCH
    elif msg_type == "SystemInformationBlock":
        return gen_rrc_bcch_dl_sch_systeminformationblock(ue), LTERRCChannel.BCCH_DL_SCH
    elif msg_type == "SIB1":
        return gen_rrc_bcch_dl_sch_sib1(ue), LTERRCChannel.BCCH_DL_SCH
    elif msg_type == "SIB2":
        return gen_rrc_bcch_dl_sch_sib2(ue), LTERRCChannel.BCCH_DL_SCH
    elif msg_type == "SIB3":
        return gen_rrc_bcch_dl_sch_sib3(ue), LTERRCChannel.BCCH_DL_SCH
    elif msg_type == "MBSFNAreaConfiguration":
        return gen_rrc_mcch_mbsfnAreaConfiguration(ue), LTERRCChannel.MCCH
    elif msg_type == "Paging":
        return gen_rrc_pcch_paging(ue), LTERRCChannel.PCCH
    elif msg_type == "CSFBParametersResponseCDMA2000":
        return gen_rrc_dl_dcch_csfbParametersResponseCDMA2000(ue), LTERRCChannel.DL_DCCH
    elif msg_type == "DLInformationTransfer":
        return gen_rrc_dl_dcch_dlInformationTransfer(ue, payl), LTERRCChannel.DL_DCCH
    elif msg_type == "HandoverFromEUTRAPreparationRequest":
        return (
            gen_rrc_dl_dcch_handoverFromEUTRAPreparationRequest(ue),
            LTERRCChannel.DL_DCCH,
        )
    elif msg_type == "MobilityFromEUTRACommand":
        return gen_rrc_dl_dcch_mobilityFromEUTRACommand(ue), LTERRCChannel.DL_DCCH
    elif msg_type == "ConnectionReconfiguration":
        return gen_rrc_dl_dcch_rrcConnectionReconfiguration(ue), LTERRCChannel.DL_DCCH
    elif msg_type == "ConnectionRelease":
        return gen_rrc_dl_dcch_rrcConnectionRelease(ue), LTERRCChannel.DL_DCCH
    elif msg_type == "SecurityModeCommand":
        return gen_rrc_dl_dcch_securityModeCommand(ue), LTERRCChannel.DL_DCCH
    elif msg_type == "CapabilityEnquiry":
        return gen_rrc_dl_dcch_ueCapabilityEnquiry(ue), LTERRCChannel.DL_DCCH
    elif msg_type == "CounterCheck":
        return gen_rrc_dl_dcch_counterCheck(ue), LTERRCChannel.DL_DCCH
    elif msg_type == "InformationRequest":
        return gen_rrc_dl_dcch_ueInformationRequest(ue), LTERRCChannel.DL_DCCH
    elif msg_type == "LoggedMeasurementConfiguration":
        return gen_rrc_dl_dcch_loggedMeasurementConfiguration(ue), LTERRCChannel.DL_DCCH
    elif msg_type == "RNReconfiguration":
        return gen_rrc_dl_dcch_rnReconfiguration(ue), LTERRCChannel.DL_DCCH
    elif msg_type == "ConnectionResume":
        return gen_rrc_dl_dcch_rrcConnectionResume(ue), LTERRCChannel.DL_DCCH
    elif msg_type == "DedicatedMessageSegment":
        return (
            gen_rrc_dl_dcch_dlDedicatedMessageSegment(ue, payl),
            LTERRCChannel.DL_DCCH,
        )
    else:
        raise ValueError(f"Unknown RRC message type: {msg_type}")


if __name__ == "__main__":
    test()
