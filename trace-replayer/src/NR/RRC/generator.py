from enum import IntEnum
from typing import Tuple
from pycrate_asn1dir import RRCNR
from context.nrue import NRContext
import json


class RRCChannel(IntEnum):
    BCCH_BCH = 0
    BCCH_DL_SCH = 1
    DL_CCCH = 2
    DL_DCCH = 3
    PCCH = 4
    UL_CCCH = 5
    UL_CCCH1 = 6
    UL_DCCH = 7
    OUT_OF_BAND = 8


#
# BROADCAST CONTROL CHANNEL (BCCH) - BCH (Broadcast Channel)
# -- ASN1START
# -- TAG-BCCH-BCH-MESSAGE-START
# BCCH-BCH-Message ::=            SEQUENCE {
#     message                         BCCH-BCH-MessageType
# }
# BCCH-BCH-MessageType ::=        CHOICE {
#     mib                             MIB,
#     messageClassExtension           SEQUENCE {}
# }
#  -- TAG-BCCH-BCH-MESSAGE-STOP
#  -- ASN1STOP


def gen_rrc_mib(ue: NRContext):
    rrc_message = RRCNR.NR_RRC_Definitions.BCCH_BCH_Message

    rrc_mib = {
        "message": {
            "mib": {
                # If the cell is `barred`, the UE **will not** attempt to connect to it
                # Not even for emergency calls!
                "cellBarred": "notBarred",
                "dmrs-TypeA-Position": "pos2",
                "intraFreqReselection": "allowed",
                "pdcch-ConfigSIB1": {"controlResourceSetZero": 0, "searchSpaceZero": 0},
                "spare": "00",
                "ssb-SubcarrierOffset": 0,
                "subCarrierSpacingCommon": "scs15or60",
                "systemFrameNumber": "00",
            }
        }
    }

    # convert to json and UPER
    rrc_mib_json = json.dumps(rrc_mib)
    rrc_message.from_json(rrc_mib_json)

    msg = rrc_message.to_uper()
    jval = rrc_message._to_jval()
    return msg, jval


# DOWNLINK COMMON CONTROL CHANNEL (DL-CCCH)
#
#  -- ASN1START
#  -- TAG-DL-CCCH-MESSAGE-START
# DL-CCCH-Message ::=             SEQUENCE {
#     message                         DL-CCCH-MessageType
# }
# DL-CCCH-MessageType ::=         CHOICE {
#     c1                              CHOICE {
#         rrcReject                       RRCReject,
#         rrcSetup                        RRCSetup,
#         spare2                          NULL,
#         spare1                          NULL
#     },
#     messageClassExtension           SEQUENCE {}
# }
#  -- TAG-DL-CCCH-MESSAGE-STOP
#  -- ASN1STOP


def gen_rrc_setup(ue: NRContext):
    """Build an RRCSetup message from scratch (ASN.1 encoded)"""

    # 1. Access the DL-DCCH-Message object (DO NOT USE .create())
    rrc_message = RRCNR.NR_RRC_Definitions.DL_CCCH_Message

    # Create the JSON object, with NECESSARY fields
    rrc_setup = {
      "message": {
        "c1": {
          "rrcSetup": {
            "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
            "criticalExtensions": {
              "rrcSetup": {
                "radioBearerConfig": {
                  "srb-ToAddModList": [
                    {
                      "srb-Identity": 1
                    }
                  ]
                },
                "masterCellGroup": {
                  "CellGroupConfig": {
                    "cellGroupId": ue.rrc_context.static.cell_group_id,
                    "rlc-BearerToAddModList": [
                      {
                        "logicalChannelIdentity": 1,
                        "servedRadioBearer": {
                          "srb-Identity": 1
                        },
                        "rlc-Config": {
                          "am": {
                            "ul-AM-RLC": {
                              "sn-FieldLength": "size12",
                              "t-PollRetransmit": "ms45",
                              "pollPDU": "infinity",
                              "pollByte": "infinity",
                              "maxRetxThreshold": "t8"
                            },
                            "dl-AM-RLC": {
                              "sn-FieldLength": "size12",
                              "t-Reassembly": "ms35",
                              "t-StatusProhibit": "ms0"
                            }
                          }
                        },
                        "mac-LogicalChannelConfig": {
                          "ul-SpecificParameters": {
                            "priority": 1,
                            "prioritisedBitRate": "infinity",
                            "bucketSizeDuration": "ms5",
                            "logicalChannelGroup": 0,
                            "schedulingRequestID": 0,
                            "logicalChannelSR-Mask": False,
                            "logicalChannelSR-DelayTimerApplied": False
                          }
                        }
                      }
                    ],
                    "mac-CellGroupConfig": {
                      "schedulingRequestConfig": {
                        "schedulingRequestToAddModList": [
                          {
                            "schedulingRequestId": 0,
                            "sr-TransMax": "n64"
                          }
                        ]
                      },
                      "bsr-Config": {
                        "periodicBSR-Timer": "sf10",
                        "retxBSR-Timer": "sf80"
                      },
                      "tag-Config": {
                        "tag-ToAddModList": [
                          {
                            "tag-Id": 0,
                            "timeAlignmentTimer": "infinity"
                          }
                        ]
                      },
                      "phr-Config": {
                        "setup": {
                          "phr-PeriodicTimer": "sf10",
                          "phr-ProhibitTimer": "sf10",
                          "phr-Tx-PowerFactorChange": "dB1",
                          "multiplePHR": False,
                          "dummy": False,
                          "phr-Type2OtherCell": False,
                          "phr-ModeOtherCG": "real"
                        }
                      },
                      "skipUplinkTxDynamic": False
                    },
                    "physicalCellGroupConfig": {
                      "pdsch-HARQ-ACK-Codebook": "dynamic"
                    },
                    "spCellConfig": {
                      "spCellConfigDedicated": {
                        "initialDownlinkBWP": {
                          "pdcch-Config": {
                            "setup": {
                              "controlResourceSetToAddModList": [
                                {
                                  "controlResourceSetId": 1,
                                  "frequencyDomainResources": "ff0000000000",
                                  "duration": 2,
                                  "cce-REG-MappingType": {
                                    "nonInterleaved": None
                                  },
                                  "precoderGranularity": "sameAsREG-bundle"
                                }
                              ],
                              "searchSpacesToAddModList": [
                                {
                                  "searchSpaceId": 2,
                                  "controlResourceSetId": 1,
                                  "monitoringSlotPeriodicityAndOffset": {
                                    "sl1": None
                                  },
                                  "monitoringSymbolsWithinSlot": "8000",
                                  "nrofCandidates": {
                                    "aggregationLevel1": "n0",
                                    "aggregationLevel2": "n8",
                                    "aggregationLevel4": "n4",
                                    "aggregationLevel8": "n0",
                                    "aggregationLevel16": "n0"
                                  },
                                  "searchSpaceType": {
                                    "ue-Specific": {
                                      "dci-Formats": "formats0-1-And-1-1"
                                    }
                                  }
                                }
                              ]
                            }
                          },
                          "pdsch-Config": {
                            "setup": {
                              "dmrs-DownlinkForPDSCH-MappingTypeA": {
                                "setup": {}
                              },
                              "tci-StatesToAddModList": [
                                {
                                  "tci-StateId": 0,
                                  "qcl-Type1": {
                                    "referenceSignal": {
                                      "ssb": 0
                                    },
                                    "qcl-Type": "typeD"
                                  }
                                }
                              ],
                              "resourceAllocation": "resourceAllocationType1",
                              "rbg-Size": "config1",
                              "prb-BundlingType": {
                                "staticBundling": {
                                  "bundleSize": "wideband"
                                }
                              },
                              "zp-CSI-RS-ResourceToAddModList": [
                                {
                                  "zp-CSI-RS-ResourceId": 0,
                                  "resourceMapping": {
                                    "frequencyDomainAllocation": {
                                      "row4": "40"
                                    },
                                    "nrofPorts": "p4",
                                    "firstOFDMSymbolInTimeDomain": 8,
                                    "cdm-Type": "fd-CDM2",
                                    "density": {
                                      "one": None
                                    },
                                    "freqBand": {
                                      "startingRB": 0,
                                      "nrofRBs": 52
                                    }
                                  },
                                  "periodicityAndOffset": {
                                    "slots40": 4
                                  }
                                }
                              ],
                              "p-ZP-CSI-RS-ResourceSet": {
                                "setup": {
                                  "zp-CSI-RS-ResourceSetId": 0,
                                  "zp-CSI-RS-ResourceIdList": [
                                    0
                                  ]
                                }
                              }
                            }
                          }
                        },
                        "uplinkConfig": {
                          "initialUplinkBWP": {
                            "pucch-Config": {
                              "setup": {
                                "resourceSetToAddModList": [
                                  {
                                    "pucch-ResourceSetId": 0,
                                    "resourceList": [
                                      0,
                                      1,
                                      2,
                                      3,
                                      4,
                                      5,
                                      6,
                                      7
                                    ]
                                  },
                                  {
                                    "pucch-ResourceSetId": 1,
                                    "resourceList": [
                                      9,
                                      10,
                                      11,
                                      12,
                                      13,
                                      14,
                                      15,
                                      16
                                    ]
                                  }
                                ],
                                "resourceToAddModList": [
                                  {
                                    "pucch-ResourceId": 0,
                                    "startingPRB": 0,
                                    "format": {
                                      "format1": {
                                        "initialCyclicShift": 0,
                                        "nrofSymbols": 14,
                                        "startingSymbolIndex": 0,
                                        "timeDomainOCC": 0
                                      }
                                    }
                                  },
                                  {
                                    "pucch-ResourceId": 1,
                                    "startingPRB": 0,
                                    "format": {
                                      "format1": {
                                        "initialCyclicShift": 6,
                                        "nrofSymbols": 14,
                                        "startingSymbolIndex": 0,
                                        "timeDomainOCC": 0
                                      }
                                    }
                                  },
                                  {
                                    "pucch-ResourceId": 2,
                                    "startingPRB": 50,
                                    "format": {
                                      "format1": {
                                        "initialCyclicShift": 0,
                                        "nrofSymbols": 14,
                                        "startingSymbolIndex": 0,
                                        "timeDomainOCC": 0
                                      }
                                    }
                                  },
                                  {
                                    "pucch-ResourceId": 3,
                                    "startingPRB": 50,
                                    "format": {
                                      "format1": {
                                        "initialCyclicShift": 6,
                                        "nrofSymbols": 14,
                                        "startingSymbolIndex": 0,
                                        "timeDomainOCC": 0
                                      }
                                    }
                                  },
                                  {
                                    "pucch-ResourceId": 4,
                                    "startingPRB": 1,
                                    "format": {
                                      "format1": {
                                        "initialCyclicShift": 0,
                                        "nrofSymbols": 14,
                                        "startingSymbolIndex": 0,
                                        "timeDomainOCC": 0
                                      }
                                    }
                                  },
                                  {
                                    "pucch-ResourceId": 5,
                                    "startingPRB": 1,
                                    "format": {
                                      "format1": {
                                        "initialCyclicShift": 6,
                                        "nrofSymbols": 14,
                                        "startingSymbolIndex": 0,
                                        "timeDomainOCC": 0
                                      }
                                    }
                                  },
                                  {
                                    "pucch-ResourceId": 6,
                                    "startingPRB": 49,
                                    "format": {
                                      "format1": {
                                        "initialCyclicShift": 0,
                                        "nrofSymbols": 14,
                                        "startingSymbolIndex": 0,
                                        "timeDomainOCC": 0
                                      }
                                    }
                                  },
                                  {
                                    "pucch-ResourceId": 7,
                                    "startingPRB": 49,
                                    "format": {
                                      "format1": {
                                        "initialCyclicShift": 6,
                                        "nrofSymbols": 14,
                                        "startingSymbolIndex": 0,
                                        "timeDomainOCC": 0
                                      }
                                    }
                                  },
                                  {
                                    "pucch-ResourceId": 8,
                                    "startingPRB": 4,
                                    "format": {
                                      "format1": {
                                        "initialCyclicShift": 0,
                                        "nrofSymbols": 14,
                                        "startingSymbolIndex": 0,
                                        "timeDomainOCC": 0
                                      }
                                    }
                                  },
                                  {
                                    "pucch-ResourceId": 9,
                                    "startingPRB": 6,
                                    "format": {
                                      "format2": {
                                        "nrofPRBs": 1,
                                        "nrofSymbols": 2,
                                        "startingSymbolIndex": 0
                                      }
                                    }
                                  },
                                  {
                                    "pucch-ResourceId": 10,
                                    "startingPRB": 6,
                                    "format": {
                                      "format2": {
                                        "nrofPRBs": 1,
                                        "nrofSymbols": 2,
                                        "startingSymbolIndex": 2
                                      }
                                    }
                                  },
                                  {
                                    "pucch-ResourceId": 11,
                                    "startingPRB": 6,
                                    "format": {
                                      "format2": {
                                        "nrofPRBs": 1,
                                        "nrofSymbols": 2,
                                        "startingSymbolIndex": 4
                                      }
                                    }
                                  },
                                  {
                                    "pucch-ResourceId": 12,
                                    "startingPRB": 6,
                                    "format": {
                                      "format2": {
                                        "nrofPRBs": 1,
                                        "nrofSymbols": 2,
                                        "startingSymbolIndex": 6
                                      }
                                    }
                                  },
                                  {
                                    "pucch-ResourceId": 13,
                                    "startingPRB": 6,
                                    "format": {
                                      "format2": {
                                        "nrofPRBs": 1,
                                        "nrofSymbols": 2,
                                        "startingSymbolIndex": 8
                                      }
                                    }
                                  },
                                  {
                                    "pucch-ResourceId": 14,
                                    "startingPRB": 6,
                                    "format": {
                                      "format2": {
                                        "nrofPRBs": 1,
                                        "nrofSymbols": 2,
                                        "startingSymbolIndex": 10
                                      }
                                    }
                                  },
                                  {
                                    "pucch-ResourceId": 15,
                                    "startingPRB": 6,
                                    "format": {
                                      "format2": {
                                        "nrofPRBs": 1,
                                        "nrofSymbols": 2,
                                        "startingSymbolIndex": 12
                                      }
                                    }
                                  },
                                  {
                                    "pucch-ResourceId": 16,
                                    "startingPRB": 44,
                                    "format": {
                                      "format2": {
                                        "nrofPRBs": 1,
                                        "nrofSymbols": 2,
                                        "startingSymbolIndex": 0
                                      }
                                    }
                                  },
                                  {
                                    "pucch-ResourceId": 17,
                                    "startingPRB": 7,
                                    "format": {
                                      "format2": {
                                        "nrofPRBs": 1,
                                        "nrofSymbols": 2,
                                        "startingSymbolIndex": 4
                                      }
                                    }
                                  }
                                ],
                                "format1": {
                                  "setup": {}
                                },
                                "format2": {
                                  "setup": {
                                    "maxCodeRate": "zeroDot35",
                                    "simultaneousHARQ-ACK-CSI": "true"
                                  }
                                },
                                "format3": {
                                  "setup": {
                                    "maxCodeRate": "zeroDot25",
                                    "simultaneousHARQ-ACK-CSI": "true"
                                  }
                                },
                                "format4": {
                                  "setup": {
                                    "maxCodeRate": "zeroDot25",
                                    "simultaneousHARQ-ACK-CSI": "true"
                                  }
                                },
                                "schedulingRequestResourceToAddModList": [
                                  {
                                    "schedulingRequestResourceId": 1,
                                    "schedulingRequestID": 0,
                                    "periodicityAndOffset": {
                                      "sl40": 7
                                    },
                                    "resource": 8
                                  }
                                ],
                                "dl-DataToUL-ACK": [
                                  4,
                                  5,
                                  6,
                                  7,
                                  8,
                                  9,
                                  11,
                                  12
                                ]
                              }
                            },
                            "pusch-Config": {
                              "setup": {
                                "txConfig": "codebook",
                                "dmrs-UplinkForPUSCH-MappingTypeA": {
                                  "setup": {
                                    "transformPrecodingDisabled": {}
                                  }
                                },
                                "pusch-PowerControl": {
                                  "msg3-Alpha": "alpha1",
                                  "p0-NominalWithoutGrant": -76,
                                  "p0-AlphaSets": [
                                    {
                                      "p0-PUSCH-AlphaSetId": 0,
                                      "p0": 0,
                                      "alpha": "alpha1"
                                    }
                                  ],
                                  "pathlossReferenceRSToAddModList": [
                                    {
                                      "pusch-PathlossReferenceRS-Id": 0,
                                      "referenceSignal": {
                                        "ssb-Index": 0
                                      }
                                    }
                                  ],
                                  "sri-PUSCH-MappingToAddModList": [
                                    {
                                      "sri-PUSCH-PowerControlId": 0,
                                      "sri-PUSCH-PathlossReferenceRS-Id": 0,
                                      "sri-P0-PUSCH-AlphaSetId": 0,
                                      "sri-PUSCH-ClosedLoopIndex": "i0"
                                    }
                                  ]
                                },
                                "resourceAllocation": "resourceAllocationType1",
                                "transformPrecoder": "disabled",
                                "codebookSubset": "nonCoherent",
                                "maxRank": 1,
                                "uci-OnPUSCH": {
                                  "setup": {
                                    "betaOffsets": {
                                      "semiStatic": {
                                        "betaOffsetACK-Index1": 11,
                                        "betaOffsetACK-Index2": 6,
                                        "betaOffsetACK-Index3": 4,
                                        "betaOffsetCSI-Part1-Index1": 13,
                                        "betaOffsetCSI-Part1-Index2": 10,
                                        "betaOffsetCSI-Part2-Index1": 13,
                                        "betaOffsetCSI-Part2-Index2": 10
                                      }
                                    },
                                    "scaling": "f1"
                                  }
                                }
                              }
                            },
                            "srs-Config": {
                              "setup": {
                                "srs-ResourceSetToAddModList": [
                                  {
                                    "srs-ResourceSetId": 0,
                                    "srs-ResourceIdList": [
                                      0
                                    ],
                                    "resourceType": {
                                      "aperiodic": {
                                        "aperiodicSRS-ResourceTrigger": 1,
                                        "slotOffset": 7
                                      }
                                    },
                                    "usage": "codebook",
                                    "p0": -84,
                                    "pathlossReferenceRS": {
                                      "ssb-Index": 0
                                    }
                                  }
                                ],
                                "srs-ResourceToAddModList": [
                                  {
                                    "srs-ResourceId": 0,
                                    "nrofSRS-Ports": "port1",
                                    "transmissionComb": {
                                      "n2": {
                                        "combOffset-n2": 0,
                                        "cyclicShift-n2": 0
                                      }
                                    },
                                    "resourceMapping": {
                                      "startPosition": 0,
                                      "nrofSymbols": "n1",
                                      "repetitionFactor": "n1"
                                    },
                                    "freqDomainPosition": 0,
                                    "freqDomainShift": 0,
                                    "freqHopping": {
                                      "c-SRS": 0,
                                      "b-SRS": 0,
                                      "b-hop": 0
                                    },
                                    "groupOrSequenceHopping": "neither",
                                    "resourceType": {
                                      "aperiodic": {}
                                    },
                                    "sequenceId": 1
                                  }
                                ]
                              }
                            }
                          },
                          "pusch-ServingCellConfig": {
                            "setup": {}
                          }
                        },
                        "pdsch-ServingCellConfig": {
                          "setup": {
                            "nrofHARQ-ProcessesForPDSCH": "n16"
                          }
                        },
                        "csi-MeasConfig": {
                          "setup": {
                            "nzp-CSI-RS-ResourceToAddModList": [
                              {
                                "nzp-CSI-RS-ResourceId": 0,
                                "resourceMapping": {
                                  "frequencyDomainAllocation": {
                                    "row2": "0020"
                                  },
                                  "nrofPorts": "p1",
                                  "firstOFDMSymbolInTimeDomain": 4,
                                  "cdm-Type": "noCDM",
                                  "density": {
                                    "one": None
                                  },
                                  "freqBand": {
                                    "startingRB": 0,
                                    "nrofRBs": 52
                                  }
                                },
                                "powerControlOffset": 0,
                                "powerControlOffsetSS": "db0",
                                "scramblingID": 1,
                                "periodicityAndOffset": {
                                  "slots40": 4
                                },
                                "qcl-InfoPeriodicCSI-RS": 0
                              },
                              {
                                "nzp-CSI-RS-ResourceId": 1,
                                "resourceMapping": {
                                  "frequencyDomainAllocation": {
                                    "row1": "20"
                                  },
                                  "nrofPorts": "p1",
                                  "firstOFDMSymbolInTimeDomain": 4,
                                  "cdm-Type": "noCDM",
                                  "density": {
                                    "three": None
                                  },
                                  "freqBand": {
                                    "startingRB": 0,
                                    "nrofRBs": 52
                                  }
                                },
                                "powerControlOffset": 0,
                                "powerControlOffsetSS": "db0",
                                "scramblingID": 1,
                                "periodicityAndOffset": {
                                  "slots40": 2
                                },
                                "qcl-InfoPeriodicCSI-RS": 0
                              },
                              {
                                "nzp-CSI-RS-ResourceId": 2,
                                "resourceMapping": {
                                  "frequencyDomainAllocation": {
                                    "row1": "20"
                                  },
                                  "nrofPorts": "p1",
                                  "firstOFDMSymbolInTimeDomain": 8,
                                  "cdm-Type": "noCDM",
                                  "density": {
                                    "three": None
                                  },
                                  "freqBand": {
                                    "startingRB": 0,
                                    "nrofRBs": 52
                                  }
                                },
                                "powerControlOffset": 0,
                                "powerControlOffsetSS": "db0",
                                "scramblingID": 1,
                                "periodicityAndOffset": {
                                  "slots40": 2
                                },
                                "qcl-InfoPeriodicCSI-RS": 0
                              },
                              {
                                "nzp-CSI-RS-ResourceId": 3,
                                "resourceMapping": {
                                  "frequencyDomainAllocation": {
                                    "row1": "20"
                                  },
                                  "nrofPorts": "p1",
                                  "firstOFDMSymbolInTimeDomain": 4,
                                  "cdm-Type": "noCDM",
                                  "density": {
                                    "three": None
                                  },
                                  "freqBand": {
                                    "startingRB": 0,
                                    "nrofRBs": 52
                                  }
                                },
                                "powerControlOffset": 0,
                                "powerControlOffsetSS": "db0",
                                "scramblingID": 1,
                                "periodicityAndOffset": {
                                  "slots40": 3
                                },
                                "qcl-InfoPeriodicCSI-RS": 0
                              },
                              {
                                "nzp-CSI-RS-ResourceId": 4,
                                "resourceMapping": {
                                  "frequencyDomainAllocation": {
                                    "row1": "20"
                                  },
                                  "nrofPorts": "p1",
                                  "firstOFDMSymbolInTimeDomain": 8,
                                  "cdm-Type": "noCDM",
                                  "density": {
                                    "three": None
                                  },
                                  "freqBand": {
                                    "startingRB": 0,
                                    "nrofRBs": 52
                                  }
                                },
                                "powerControlOffset": 0,
                                "powerControlOffsetSS": "db0",
                                "scramblingID": 1,
                                "periodicityAndOffset": {
                                  "slots40": 3
                                },
                                "qcl-InfoPeriodicCSI-RS": 0
                              }
                            ],
                            "nzp-CSI-RS-ResourceSetToAddModList": [
                              {
                                "nzp-CSI-ResourceSetId": 0,
                                "nzp-CSI-RS-Resources": [
                                  0
                                ]
                              },
                              {
                                "nzp-CSI-ResourceSetId": 1,
                                "nzp-CSI-RS-Resources": [
                                  1,
                                  2,
                                  3,
                                  4
                                ],
                                "trs-Info": "true"
                              }
                            ],
                            "csi-IM-ResourceToAddModList": [
                              {
                                "csi-IM-ResourceId": 0,
                                "csi-IM-ResourceElementPattern": {
                                  "pattern1": {
                                    "subcarrierLocation-p1": "s4",
                                    "symbolLocation-p1": 8
                                  }
                                },
                                "freqBand": {
                                  "startingRB": 0,
                                  "nrofRBs": 52
                                },
                                "periodicityAndOffset": {
                                  "slots40": 4
                                }
                              }
                            ],
                            "csi-IM-ResourceSetToAddModList": [
                              {
                                "csi-IM-ResourceSetId": 0,
                                "csi-IM-Resources": [
                                  0
                                ]
                              }
                            ],
                            "csi-ResourceConfigToAddModList": [
                              {
                                "csi-ResourceConfigId": 0,
                                "csi-RS-ResourceSetList": {
                                  "nzp-CSI-RS-SSB": {
                                    "nzp-CSI-RS-ResourceSetList": [
                                      0
                                    ]
                                  }
                                },
                                "bwp-Id": 0,
                                "resourceType": "periodic"
                              },
                              {
                                "csi-ResourceConfigId": 1,
                                "csi-RS-ResourceSetList": {
                                  "csi-IM-ResourceSetList": [
                                    0
                                  ]
                                },
                                "bwp-Id": 0,
                                "resourceType": "periodic"
                              },
                              {
                                "csi-ResourceConfigId": 2,
                                "csi-RS-ResourceSetList": {
                                  "nzp-CSI-RS-SSB": {
                                    "nzp-CSI-RS-ResourceSetList": [
                                      1
                                    ]
                                  }
                                },
                                "bwp-Id": 0,
                                "resourceType": "periodic"
                              }
                            ],
                            "csi-ReportConfigToAddModList": [
                              {
                                "reportConfigId": 0,
                                "resourcesForChannelMeasurement": 0,
                                "csi-IM-ResourcesForInterference": 1,
                                "reportConfigType": {
                                  "periodic": {
                                    "reportSlotConfig": {
                                      "slots40": 8
                                    },
                                    "pucch-CSI-ResourceList": [
                                      {
                                        "uplinkBandwidthPartId": 0,
                                        "pucch-Resource": 17
                                      }
                                    ]
                                  }
                                },
                                "reportQuantity": {
                                  "cri-RI-PMI-CQI": None
                                },
                                "reportFreqConfiguration": {
                                  "cqi-FormatIndicator": "widebandCQI",
                                  "pmi-FormatIndicator": "widebandPMI"
                                },
                                "timeRestrictionForChannelMeasurements": "notConfigured",
                                "timeRestrictionForInterferenceMeasurements": "notConfigured",
                                "groupBasedBeamReporting": {
                                  "disabled": {}
                                },
                                "cqi-Table": "table1",
                                "subbandSize": "value1",
                                "non-PMI-PortIndication": [
                                  {
                                    "portIndex1": None
                                  }
                                ]
                              }
                            ]
                          }
                        },
                        "tag-Id": 0
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }

    # convert to json and UPER
    rrc_setup_json = json.dumps(rrc_setup)
    rrc_message.from_json(rrc_setup_json)

    msg = rrc_message.to_uper()
    jval = rrc_message._to_jval()
    return msg, jval


def gen_rrc_reject(ue: NRContext):
    rrc_message = RRCNR.NR_RRC_Definitions.DL_CCCH_Message

    # Create the JSON object with necessary fields
    rrc_reject = {
        "message": {
            "c1": {
                "rrcReject": {
                    "criticalExtensions": {"rrcReject": {"waitTime": 1}}  # 1sec
                }
            }
        }
    }

    # Convert to JSON
    rrc_reject_json = json.dumps(rrc_reject)

    # Decode the JSON into the ASN.1 object
    rrc_message.from_json(rrc_reject_json)

    # Encode the message to UPER
    encoded_msg = rrc_message.to_uper()

    jval = rrc_message._to_jval()
    return encoded_msg, jval


#
# DOWNLINK SHARED CONTROL CHANNEL (DL-SCH)
#
#  -- ASN1START
#  -- TAG-BCCH-DL-SCH-MESSAGE-START
# BCCH-DL-SCH-Message ::=         SEQUENCE {
#     message                         BCCH-DL-SCH-MessageType
# }
# BCCH-DL-SCH-MessageType ::=     CHOICE {
#     c1                              CHOICE {
#         systemInformation               SystemInformation,
#         systemInformationBlockType1     SIB1
#     },
#     messageClassExtension           SEQUENCE {}
# }
#  -- TAG-BCCH-DL-SCH-MESSAGE-STOP
#  -- ASN1STOP


# https://www.techtrained.com/cell-status-cell-reservation/
# The UAC (UE Access Control) barring information must be provided
# in the SIB1 message to indicate for the UE whether it should attempt
# to connect to the cell or not.
def gen_rrc_sib1(ue: NRContext):

    rrc_message = RRCNR.NR_RRC_Definitions.BCCH_DL_SCH_Message

    rrc_sib1 = {
      "message": {
        "c1": {
          "systemInformationBlockType1": {
            "cellSelectionInfo": {
              "q-RxLevMin": -70,
              "q-QualMin": -20
            },
            "cellAccessRelatedInfo": {
                "plmn-IdentityInfoList": [
                    {
                        "cellIdentity": ue.rrc_context.static.nr_cell_identity,
                        # Must be notReserved, as UE is usually not an operator
                        "cellReservedForOperatorUse": "notReserved",
                        "plmn-IdentityList": [
                            {
                                "mcc": list(
                                    map(int, list(ue.rrc_context.static.mcc))
                                ),
                                "mnc": list(
                                    map(int, list(ue.rrc_context.static.mnc))
                                ),
                            }
                        ],
                        "trackingAreaCode": str(
                            ue.rrc_context.static.tac
                        ).zfill(6),
                    }
                ]
            },
            "connEstFailureControl": {
              "connEstFailCount": "n1",
              "connEstFailOffsetValidity": "s30",
              "connEstFailOffset": 1
            },
            "servingCellConfigCommon": {
              "downlinkConfigCommon": {
                "frequencyInfoDL": {
                  "frequencyBandList": [
                    {
                      "freqBandIndicatorNR": 78
                    }
                  ],
                  "offsetToPointA": 4,
                  "scs-SpecificCarrierList": [
                    {
                      "offsetToCarrier": 0,
                      "subcarrierSpacing": "kHz30",
                      "carrierBandwidth": 51,
                      "txDirectCurrentLocation": 306
                    }
                  ]
                },
                "initialDownlinkBWP": {
                  "genericParameters": {
                    "locationAndBandwidth": 13750,
                    "subcarrierSpacing": "kHz30"
                  },
                  "pdcch-ConfigCommon": {
                    "setup": {
                      "commonSearchSpaceList": [
                        {
                          "searchSpaceId": 1,
                          "controlResourceSetId": 0,
                          "monitoringSlotPeriodicityAndOffset": {
                            "sl2": 0
                          },
                          "monitoringSymbolsWithinSlot": "8000",
                          "nrofCandidates": {
                            "aggregationLevel1": "n0",
                            "aggregationLevel2": "n0",
                            "aggregationLevel4": "n1",
                            "aggregationLevel8": "n0",
                            "aggregationLevel16": "n0"
                          },
                          "searchSpaceType": {
                            "common": {
                              "dci-Format0-0-AndFormat1-0": {}
                            }
                          }
                        }
                      ],
                      "searchSpaceSIB1": 0,
                      "pagingSearchSpace": 1,
                      "ra-SearchSpace": 1
                    }
                  },
                  "pdsch-ConfigCommon": {
                    "setup": {
                      "pdsch-TimeDomainAllocationList": [
                        {
                          "mappingType": "typeA",
                          "startSymbolAndLength": 53
                        },
                        {
                          "mappingType": "typeA",
                          "startSymbolAndLength": 72
                        }
                      ]
                    }
                  }
                },
                "bcch-Config": {
                  "modificationPeriodCoeff": "n4"
                },
                "pcch-Config": {
                  "defaultPagingCycle": "rf128",
                  "nAndPagingFrameOffset": {
                    "halfT": 0
                  },
                  "ns": "one"
                }
              },
              "uplinkConfigCommon": {
                "frequencyInfoUL": {
                  "frequencyBandList": [
                    {
                      "freqBandIndicatorNR": 78
                    }
                  ],
                  "absoluteFrequencyPointA": 621388,
                  "scs-SpecificCarrierList": [
                    {
                      "offsetToCarrier": 0,
                      "subcarrierSpacing": "kHz30",
                      "carrierBandwidth": 51
                    }
                  ]
                },
                "initialUplinkBWP": {
                  "genericParameters": {
                    "locationAndBandwidth": 13750,
                    "subcarrierSpacing": "kHz30"
                  },
                  "rach-ConfigCommon": {
                    "setup": {
                      "rach-ConfigGeneric": {
                        "prach-ConfigurationIndex": 159,
                        "msg1-FDM": "one",
                        "msg1-FrequencyStart": 11,
                        "zeroCorrelationZoneConfig": 0,
                        "preambleReceivedTargetPower": -100,
                        "preambleTransMax": "n7",
                        "powerRampingStep": "dB4",
                        "ra-ResponseWindow": "sl20"
                      },
                      "ssb-perRACH-OccasionAndCB-PreamblesPerSSB": {
                        "one": "n64"
                      },
                      "ra-ContentionResolutionTimer": "sf64",
                      "prach-RootSequenceIndex": {
                        "l139": 1
                      },
                      "msg1-SubcarrierSpacing": "kHz30",
                      "restrictedSetConfig": "unrestrictedSet"
                    }
                  },
                  "pusch-ConfigCommon": {
                    "setup": {
                      "pusch-TimeDomainAllocationList": [
                        {
                          "k2": 4,
                          "mappingType": "typeA",
                          "startSymbolAndLength": 27
                        },
                        {
                          "k2": 5,
                          "mappingType": "typeA",
                          "startSymbolAndLength": 27
                        },
                        {
                          "k2": 6,
                          "mappingType": "typeA",
                          "startSymbolAndLength": 27
                        },
                        {
                          "k2": 7,
                          "mappingType": "typeA",
                          "startSymbolAndLength": 27
                        },
                        {
                          "k2": 11,
                          "mappingType": "typeA",
                          "startSymbolAndLength": 27
                        }
                      ],
                      "msg3-DeltaPreamble": 6,
                      "p0-NominalWithGrant": -76
                    }
                  },
                  "pucch-ConfigCommon": {
                    "setup": {
                      "pucch-ResourceCommon": 11,
                      "pucch-GroupHopping": "neither",
                      "p0-nominal": -90
                    }
                  }
                },
                "timeAlignmentTimerCommon": "infinity"
              },
              "n-TimingAdvanceOffset": "n25600",
              "ssb-PositionsInBurst": {
                "inOneGroup": "80"
              },
              "ssb-PeriodicityServingCell": "ms10",
              "tdd-UL-DL-ConfigurationCommon": {
                "referenceSubcarrierSpacing": "kHz30",
                "pattern1": {
                  "dl-UL-TransmissionPeriodicity": "ms5",
                  "nrofDownlinkSlots": 6,
                  "nrofDownlinkSymbols": 8,
                  "nrofUplinkSlots": 3,
                  "nrofUplinkSymbols": 0
                }
              },
              "ss-PBCH-BlockPower": -16
            },
            "ue-TimersAndConstants": {
              "t300": "ms1000",
              "t301": "ms1000",
              "t310": "ms1000",
              "n310": "n1",
              "t311": "ms3000",
              "n311": "n1",
              "t319": "ms1000"
            }
          }
        }
      }
    }


    # x =  {
    #     "message": {
    #         "c1": {
    #             "systemInformationBlockType1": {
    #                 "cellAccessRelatedInfo": {
    #                     "plmn-IdentityInfoList": [
    #                         {
    #                             "cellIdentity": ue.rrc_context.static.nr_cell_identity,
    #                             # Must be notReserved, as UE is usually not an operator
    #                             "cellReservedForOperatorUse": "notReserved",
    #                             "plmn-IdentityList": [
    #                                 {
    #                                     "mcc": list(
    #                                         map(int, list(ue.rrc_context.static.mcc))
    #                                     ),
    #                                     "mnc": list(
    #                                         map(int, list(ue.rrc_context.static.mnc))
    #                                     ),
    #                                 }
    #                             ],
    #                             "trackingAreaCode": str(
    #                                 ue.rrc_context.static.tac
    #                             ).zfill(6),
    #                         }
    #                     ]
    #                 },
    #                 "servingCellConfigCommon": {
    #                     "downlinkConfigCommon": {
    #                         "frequencyInfoDL": {
    #                             "frequencyBandList": [
    #                                 {
    #                                     "nr-NS-PmaxList": [
    #                                         {"additionalSpectrumEmission": 7}
    #                                     ]
    #                                 }
    #                             ],
    #                             "offsetToPointA": 1,
    #                             "scs-SpecificCarrierList": [
    #                                 {
    #                                     "offsetToCarrier": 1,
    #                                     "subcarrierSpacing": "kHz30",
    #                                     # This represents 20MHz bw, which is taken from a real-world packet
    #                                     "carrierBandwidth": 51,
    #                                 }
    #                             ],
    #                         },
    #                         "initialDownlinkBWP": {
    #                             "genericParameters": {
    #                                 "locationAndBandwidth": 1,
    #                                 "subcarrierSpacing": "kHz30",
    #                             },
    #                             "pdcch-ConfigCommon": {
    #                                 "setup": {
    #                                     "controlResourceSetZero": 0,
    #                                     "searchSpaceZero": 0,
    #                                     "commonSearchSpaceList": [
    #                                         {
    #                                             "searchSpaceId": 0,
    #                                             "controlResourceSetId": 0,
    #                                             "monitoringSlotPeriodicityAndOffset": {
    #                                                 "sl2": 0
    #                                             },
    #                                             "duration": 2,
    #                                             "monitoringSymbolsWithinSlot": "00000000000000",
    #                                             "nrofCandidates": {
    #                                                 "aggregationLevel1": "n4",
    #                                                 "aggregationLevel2": "n4",
    #                                                 "aggregationLevel4": "n4",
    #                                                 "aggregationLevel8": "n4",
    #                                                 "aggregationLevel16": "n4",
    #                                             },
    #                                             "searchSpaceType": {
    #                                                 "common": {
    #                                                     "dci-Format2-0": {
    #                                                         "nrofCandidates-SFI": {
    #                                                             "aggregationLevel1": "n1",
    #                                                             "aggregationLevel2": "n1",
    #                                                             "aggregationLevel4": "n1",
    #                                                             "aggregationLevel8": "n1",
    #                                                             "aggregationLevel16": "n1",
    #                                                         }
    #                                                     }
    #                                                 }
    #                                             },
    #                                         }
    #                                     ],
    #                                 }
    #                             },
    #                             "pdsch-ConfigCommon": {
    #                                 "setup": {
    #                                     "pdsch-TimeDomainAllocationList": [
    #                                         {
    #                                             "k0": 0,
    #                                             "mappingType": "typeA",
    #                                             "startSymbolAndLength": 0,
    #                                         }
    #                                     ]
    #                                 },
    #                             },
    #                         },
    #                         "pcch-Config": {
    #                             "defaultPagingCycle": "rf32",
    #                             "ns": "two",
    #                             "nAndPagingFrameOffset": {"halfT": 0},
    #                         },
    #                         "bcch-Config": {"modificationPeriodCoeff": "n2"},
    #                     },
    #                     "ssb-PositionsInBurst": {
    #                         "inOneGroup": "00000000",
    #                     },
    #                     "ssb-PeriodicityServingCell": "ms20",
    #                     "ss-PBCH-BlockPower": -50,
    #                     "uplinkConfigCommon": {
    #                         "frequencyInfoUL": {
    #                             "scs-SpecificCarrierList": [
    #                                 {
    #                                     "offsetToCarrier": 1,
    #                                     "subcarrierSpacing": "kHz30",
    #                                     "carrierBandwidth": 51,
    #                                 }
    #                             ],
    #                         },
    #                         "initialUplinkBWP": {
    #                             "genericParameters": {
    #                                 "locationAndBandwidth": 1,
    #                                 "subcarrierSpacing": "kHz30",
    #                             },
    #                             "rach-ConfigCommon": {
    #                                 "setup": {
    #                                     "rach-ConfigGeneric": {
    #                                         "prach-ConfigurationIndex": 1,
    #                                         "msg1-FDM": "one",
    #                                         "msg1-FrequencyStart": 1,
    #                                         "zeroCorrelationZoneConfig": 1,
    #                                         "preambleReceivedTargetPower": -100,
    #                                         "preambleTransMax": "n10",
    #                                         "powerRampingStep": "dB0",
    #                                         "ra-ResponseWindow": "sl10",
    #                                     },
    #                                     "prach-RootSequenceIndex": {"l839": 0},
    #                                     "ra-ContentionResolutionTimer": "sf24",
    #                                     "restrictedSetConfig": "unrestrictedSet",
    #                                 }
    #                             },
    #                             "pucch-ConfigCommon": {
    #                                 "setup": {
    #                                     "pucch-GroupHopping": "neither",
    #                                 },
    #                             },
    #                             "pusch-ConfigCommon": {
    #                                 "setup": {
    #                                     "groupHoppingEnabledTransformPrecoding": "enabled",
    #                                     "msg3-DeltaPreamble": 1,
    #                                     "p0-NominalWithGrant": -100,
    #                                 }
    #                             },
    #                         },
    #                         "timeAlignmentTimerCommon": "infinity",
    #                     },
    #                 },
    #                 # Whether the full I-RNTI (40 bit), or the short I-RNTI (24 bit) is used
    #                 "useFullResumeID": "true",
    #                 # Access categories for barring are defined in Table 6.22.2.3-1: Access Categories
    #                 # "uac-BarringInfo": {},
    #                 # Timers and info for the UE to be satisfied with the cell
    #                 "ue-TimersAndConstants": {
    #                     "t300": "ms1000",
    #                     "t301": "ms1000",
    #                     "t310": "ms1000",
    #                     "n310": "n1",
    #                     "t311": "ms1000",
    #                     "n311": "n1",
    #                     "t319": "ms1000",
    #                 },
    #             },
    #         }
    #     }
    # }

    # convert to json and UPER
    rrc_sib1_json = json.dumps(rrc_sib1)
    rrc_message.from_json(rrc_sib1_json)

    msg = rrc_message.to_uper()
    jval = rrc_message._to_jval()
    return msg, jval


def gen_rrc_system_information(ue: NRContext):
    msg = RRCNR.NR_RRC_Definitions.BCCH_DL_SCH_Message

    system_information = {
        "message": {
            "c1": {
                "systemInformation": {
                    "criticalExtensions": {
                        "systemInformation": {
                            "sib-TypeAndInfo": [
                                {
                                    "sib6": {
                                        "messageIdentifier": "1100110011001100",
                                        "serialNumber": "1100110011001100",
                                        "warningType": "aaaa",  # 'ABCD' in binary
                                    }
                                }
                            ]
                        }
                    }
                }
            }
        }
    }

    system_information_json = json.dumps(system_information)
    msg.from_json(system_information_json)

    encoded_msg = msg.to_uper()

    jval = msg._to_jval()
    return encoded_msg, jval


#
# DOWNLINK DEDICATED CONTROL CHANNEL (DL-DCCH)
#
#  -- ASN1START
#  -- TAG-DL-DCCH-MESSAGE-START
# DL-DCCH-Message ::=                  SEQUENCE {
#     message                             DL-DCCH-MessageType
# }
# DL-DCCH-MessageType ::=             CHOICE {
#     c1                                  CHOICE {
#         rrcReconfiguration                  RRCReconfiguration,
#         rrcResume                           RRCResume,
#         rrcRelease                          RRCRelease,
#         rrcReestablishment                  RRCReestablishment,
#         securityModeCommand                 SecurityModeCommand,
#         ueCapabilityEnquiry                 UECapabilityEnquiry,
#         dlInformationTransfer               DLInformationTransfer, -- GENERATED FROM NAS LAYER AND WRAPPED IN RRC
#         counterCheck                        CounterCheck, -- This is very relevant for RRC security:
#                                             https://www.telecomtrainer.com/counter-check/
#                                             It is used to verify the integrity of the RRC connection.
#         mobilityFromNRCommand               MobilityFromNRCommand,
#         dlDedicatedMessageSegment-r16       DLDedicatedMessageSegment-r16,
#         ueInformationRequest-r16            UEInformationRequest-r16,
#         dlInformationTransferMRDC-r16       DLInformationTransferMRDC-r16,
#         loggedMeasurementConfiguration-r16  LoggedMeasurementConfiguration-r16,
#                 spare3 NULL,spare2 NULL,spare1 NULL
#     },
#     messageClassExtension   SEQUENCE {}
# }
#  -- TAG-DL-DCCH-MESSAGE-STOP
#  -- ASN1STOP


def gen_rrc_reconfiguration(ue: NRContext):
    rrc_message = RRCNR.NR_RRC_Definitions.DL_DCCH_Message

    rrc_reconfig = {
        "message": {
            "c1": {
                "rrcReconfiguration": {
                    "criticalExtensions": {
                        "rrcReconfiguration": {
                            "radioBearerConfig": {},
                        }
                    },
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                }
            }
        }
    }

    # convert to json and UPER
    rrc_reconfig_json = json.dumps(rrc_reconfig)
    rrc_message.from_json(rrc_reconfig_json)

    msg = rrc_message.to_uper()
    jval = rrc_message._to_jval()
    return msg, jval


def gen_rrc_resume(ue: NRContext):
    rrc_message = RRCNR.NR_RRC_Definitions.DL_DCCH_Message

    # Create the JSON object with necessary fields
    rrc_resume = {
        "message": {
            "c1": {
                "rrcResume": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "rrcResume": {
                            "radioBearerConfig": {
                                "srb-ToAddModList": [
                                    {
                                        "srb-Identity": 1,  # Set which SRB we are talking about (PDCP)
                                        "reestablishPDCP": "true",  # ASN.1 has only a true enum variant here
                                        "pdcp-Config": {
                                            "drb": {
                                                "discardTimer": "infinity",
                                                "pdcp-SN-SizeUL": "len12bits",
                                                "pdcp-SN-SizeDL": "len12bits",
                                                "headerCompression": {"notUsed": None},
                                            }
                                        },
                                    }
                                ]
                            },
                        }
                    },
                }
            }
        }
    }

    # Convert to JSON
    rrc_resume_json = json.dumps(rrc_resume)

    # Decode the JSON into the ASN.1 object
    rrc_message.from_json(rrc_resume_json)

    # Encode the message to UPER
    encoded_msg = rrc_message.to_uper()

    jval = rrc_message._to_jval()
    return encoded_msg, jval


def gen_rrc_release(ue: NRContext):
    rrc_message = RRCNR.NR_RRC_Definitions.DL_DCCH_Message

    # Create the JSON object with necessary fields
    rrc_release = {
        "message": {
            "c1": {
                "rrcRelease": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        # Add a I RNTI here
                        "rrcRelease": {
                            "suspendConfig": {
                                "fullI-RNTI": format(
                                    ue.rrc_context.static.full_i_rnti, "040b"
                                )[:40]
                                + "b",
                                "shortI-RNTI": format(
                                    ue.rrc_context.static.full_i_rnti, "040b"
                                )[:24]
                                + "b",
                                "ran-PagingCycle": "rf32",
                                # cf. TS 33.501
                                # Otherwise, the gNB shall include the same NCC associated with the current KgNB in the <RRC Connection
                                # Inactive> message. The NCC is used for AS security.
                                "nextHopChainingCount": ue.nas_context.ncc,
                            },
                        }
                    },
                }
            }
        }
    }

    rrc_release_json = json.dumps(rrc_release)
    rrc_message.from_json(rrc_release_json)

    encoded_msg = rrc_message.to_uper()
    jval = rrc_message._to_jval()
    return encoded_msg, jval


def gen_rrc_reestablishment(ue: NRContext):
    rrc_message = RRCNR.NR_RRC_Definitions.DL_DCCH_Message

    # Create the JSON object with necessary fields
    rrc_msg = {
        "message": {
            "c1": {
                "rrcReestablishment": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "rrcReestablishment": {
                            "nextHopChainingCount": ue.nas_context.ncc,  # cf. TS 33.501
                        }
                    },
                }
            }
        }
    }

    rrc_msg_json = json.dumps(rrc_msg)
    rrc_message.from_json(rrc_msg_json)

    encoded_msg = rrc_message.to_uper()

    jval = rrc_message._to_jval()
    return encoded_msg, jval


def gen_rrc_securitymodecommand(ue: NRContext):
    rrc_msg = RRCNR.NR_RRC_Definitions.DL_DCCH_Message

    # Generate the keys for access stratum
    ue.derive_as_keys()

    # Create the JSON object with necessary fields
    rrc_security = {
        "message": {
            "c1": {
                "securityModeCommand": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "securityModeCommand": {
                            "securityConfigSMC": {
                                "securityAlgorithmConfig": {
                                    # Only specify one, as this these are the actually chosen algorithms
                                    # for integrity and ciphering, there cannot be multiple.
                                    "cipheringAlgorithm": "nea"
                                    + str(ue.rrc_context.selected_enc_algo),
                                    "integrityProtAlgorithm": "nia"
                                    + str(ue.rrc_context.selected_int_algo),
                                },
                            }
                        }
                    },
                }
            }
        }
    }

    # The message is authenticated on the PDCP layer
    # both for RRC and UP, so RRC is not handling
    # this layer. Consequently, we cannot check
    # the PDCP layer, since it is not in scope of
    # our testing. However, the handling of this message
    # is nevertheless tested. E.g. whether nea0 and nia0
    # are rejected or not.

    rrc_security_json = json.dumps(rrc_security)
    rrc_msg.from_json(rrc_security_json)

    # We have sent an SMCommand
    ue.rrc_context.smcmd_sent = True

    encoded_msg = rrc_msg.to_uper()

    jval = rrc_msg._to_jval()
    return encoded_msg, jval


def gen_rrc_dlInformationTransfer(ue: NRContext, payl: bytes):
    rrc_msg = RRCNR.NR_RRC_Definitions.DL_DCCH_Message

    # Create the JSON object with necessary fields
    rrc_dl_info = {
        "message": {
            "c1": {
                "dlInformationTransfer": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "dlInformationTransfer": {
                            "dedicatedNAS-Message": payl.hex(),
                        }
                    },
                }
            }
        }
    }

    rrc_dl_info_json = json.dumps(rrc_dl_info)
    rrc_msg.from_json(rrc_dl_info_json)

    encoded_msg = rrc_msg.to_uper()

    jval = rrc_msg._to_jval()
    return encoded_msg, jval


def gen_rrc_ueCapabilityReq(ue: NRContext):
    msg = RRCNR.NR_RRC_Definitions.DL_DCCH_Message

    ue_capability_req = {
        "message": {
            "c1": {
                "ueCapabilityEnquiry": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "ueCapabilityEnquiry": {
                            "ue-CapabilityRAT-RequestList": [
                                {
                                    "rat-Type": "eutra-nr",  # radio access tech
                                },
                                {
                                    "rat-Type": "nr",  # radio access tech
                                },
                            ]
                        }
                    },
                }
            }
        }
    }

    ue_capability_req_json = json.dumps(ue_capability_req)
    msg.from_json(ue_capability_req_json)

    encoded_msg = msg.to_uper()

    jval = msg._to_jval()
    return encoded_msg, jval

def gen_rrc_ueInformationReq(ue: NRContext):
    msg = RRCNR.NR_RRC_Definitions.DL_DCCH_Message

    ue_information_req = {
        "message": {
            "c1": {
                "ueInformationRequest-r16": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "ueInformationRequest-r16": {
                            "idleModeMeasurementReq-r16": "true",
                            "logMeasReportReq-r16": "true",
                            "connEstFailReportReq-r16": "true",
                            "ra-ReportReq-r16": "true",
                            "rlf-ReportReq-r16": "true",
                            "mobilityHistoryReportReq-r16": "true",
                        }
                    },
                }
            }
        }
    }

    ue_capability_req_json = json.dumps(ue_information_req)
    msg.from_json(ue_capability_req_json)

    encoded_msg = msg.to_uper()

    jval = msg._to_jval()
    return encoded_msg, jval



# The MSB values are retrieved from the PDCP layer
# which we do not track. So we can fuzz arbitrarily.
def gen_rrc_counterCheck(ue: NRContext):
    msg = RRCNR.NR_RRC_Definitions.DL_DCCH_Message

    counter_check = {
        "message": {
            "c1": {
                "counterCheck": {
                    "rrc-TransactionIdentifier": ue.rrc_context.get_next_transaction_id(),
                    "criticalExtensions": {
                        "counterCheck": {
                            "drb-CountMSB-InfoList": [
                                {
                                    "drb-Identity": 1,
                                    "countMSB-Uplink": 3,
                                    "countMSB-Downlink": 3,
                                }
                            ]
                        }
                    },
                }
            }
        }
    }

    counter_check_json = json.dumps(counter_check)
    msg.from_json(counter_check_json)

    encoded_msg = msg.to_uper()

    jval = msg._to_jval()
    return encoded_msg, jval


#
# DOWNLINK PAGING CONTROL CHANNEL (PCCH)
#
# -- ASN1START
#  -- TAG-PCCH-PCH-MESSAGE-START
# PCCH-Message ::=                SEQUENCE {
#     message                         PCCH-MessageType
# }
# PCCH-MessageType ::=            CHOICE {
#     c1                              CHOICE {
#         paging                          Paging,
#         spare1  NULL
#     },
#     messageClassExtension       SEQUENCE {}
# }
#  -- TAG-PCCH-PCH-MESSAGE-STOP
#  -- ASN1STOP


def gen_rrc_paging(ue: NRContext):
    msg = RRCNR.NR_RRC_Definitions.PCCH_Message

    paging_msg = {
        "message": {
            "c1": {
                "paging": {
                    "pagingRecordList": [
                        {
                            "ue-Identity": {
                                "ng-5G-S-TMSI":
                                # The IE NG-5G-S-TMSI contains a 5G S-Temporary Mobile Subscription Identifier (5G-S-TMSI),
                                # a temporary UE identity provided by the 5GC which uniquely identifies the UE within the tracking area,
                                # see TS 23.003 [21].
                                # It is part of the GUTI = [MCC, MNC, AMF REGION ID, AMF SET ID, AMF POINTER, 5G-S-TMSI]
                                str(ue.nas_context.tmsi).zfill(6)
                            }
                        }
                    ]
                }
            }
        }
    }

    paging_msg_json = json.dumps(paging_msg)
    msg.from_json(paging_msg_json)

    encoded_msg = msg.to_uper()

    jval = msg._to_jval()
    return encoded_msg, jval


# Returns a tuple with the message and the Channel ID
def gen_rrc(ue: NRContext, msg_type: str, payl: bytes = b"") -> Tuple[bytes, dict, int]:

    # Big switch statement to generate the RRC message
    # Only DLInformationTransfer can have payload, but
    # we will pass it as an optional argument

    if msg_type == "MIB":
        msg, jval = gen_rrc_mib(ue)
        return msg, jval, RRCChannel.BCCH_BCH.value
    elif msg_type == "Setup":
        msg, jval  = gen_rrc_setup(ue)
        return msg, jval, RRCChannel.DL_CCCH.value
    elif msg_type == "Reject":
        msg, jval  = gen_rrc_reject(ue)
        return msg, jval, RRCChannel.DL_CCCH.value
    elif msg_type == "SIB1":
        msg, jval  = gen_rrc_sib1(ue)
        return msg, jval, RRCChannel.BCCH_DL_SCH.value
    elif msg_type == "SystemInformation":
        msg, jval  = gen_rrc_system_information(ue)
        return msg, jval, RRCChannel.BCCH_DL_SCH.value
    elif msg_type == "Reconfiguration":
        msg, jval  = gen_rrc_reconfiguration(ue)
        return msg, jval, RRCChannel.DL_DCCH.value
    elif msg_type == "Resume":
        msg, jval  = gen_rrc_resume(ue)
        return msg, jval, RRCChannel.DL_DCCH.value
    elif msg_type == "Release":
        msg, jval  = gen_rrc_release(ue)
        return msg, jval, RRCChannel.DL_DCCH.value
    elif msg_type == "Reestablishment":
        msg, jval  = gen_rrc_reestablishment(ue)
        return msg, jval, RRCChannel.DL_DCCH.value
    elif msg_type == "SecurityModeCommand":
        msg, jval  = gen_rrc_securitymodecommand(ue)
        return msg, jval, RRCChannel.DL_DCCH.value
    elif msg_type == "DLInformationTransfer":
        msg, jval  = gen_rrc_dlInformationTransfer(ue, payl)
        return msg, jval, RRCChannel.DL_DCCH.value
    elif msg_type == "UECapabilityReq":
        msg, jval  = gen_rrc_ueCapabilityReq(ue)
        return msg, jval, RRCChannel.DL_DCCH.value
    elif msg_type == "UEInformationReq":
        msg, jval  = gen_rrc_ueInformationReq(ue)
        return msg, jval, RRCChannel.DL_DCCH.value
    elif msg_type == "CounterCheck":
        msg, jval  = gen_rrc_counterCheck(ue)
        return msg, jval, RRCChannel.DL_DCCH.value
    elif msg_type == "Paging":
        msg, jval  = gen_rrc_paging(ue)
        return msg, jval, RRCChannel.PCCH.value
