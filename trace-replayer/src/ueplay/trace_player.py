from argparse import ArgumentParser
from typing import List, Tuple
import sys
import time

sys.path.insert(0, "./src")

from NR.RRC.handler import handle_ul_rrc
from context.nrue import NRContext
from config.trace_cfg import JmpTraceConfig
from config.log_cfg import logger
from shim.software_baseband import SoftwareBaseBand
from shim.quectel_baseband import QuectelBaseBand

from ueplay.trace_lib import *
import json

# Default trace path (UERANSIM)
TRACE_PATH = "./data/traces/ueransim.yaml"


def trace_test():
    input_traces = [
        ["RRC-MIBSIB1"],
        ["RRC-SystemInformation"],
        ["RRC-Setup"],
        ["RRC-Reject"],
        ["RRC-Reconfiguration"],
        ["RRC-Resume"],
        ["RRC-Reestablishment"],
        ["RRC-SecurityModeCommand"],
        ["RRC-UECapabilityReq"],
        ["RRC-CounterCheck"],
        ["RRC-Paging"],
        ["RRC-MIBSIB1", "RRC-MIBSIB1"],
        ["RRC-MIBSIB1", "RRC-SystemInformation"],
        ["RRC-MIBSIB1", "RRC-Setup"],
        ["RRC-MIBSIB1", "RRC-Reject"],
        ["RRC-MIBSIB1", "RRC-Reconfiguration"],
        ["RRC-MIBSIB1", "RRC-Resume"],
        ["RRC-MIBSIB1", "RRC-Reestablishment"],
        ["RRC-MIBSIB1", "RRC-SecurityModeCommand"],
        ["RRC-MIBSIB1", "RRC-UECapabilityReq"],
        ["RRC-MIBSIB1", "RRC-CounterCheck"],
        ["RRC-MIBSIB1", "RRC-Paging"],
        ["RRC-SystemInformation", "RRC-MIBSIB1"],
        ["RRC-SystemInformation", "RRC-SystemInformation"],
        ["RRC-SystemInformation", "RRC-Setup"],
        ["RRC-SystemInformation", "RRC-Reject"],
        ["RRC-SystemInformation", "RRC-Reconfiguration"],
        ["RRC-SystemInformation", "RRC-Resume"],
        ["RRC-SystemInformation", "RRC-Reestablishment"],
        ["RRC-SystemInformation", "RRC-SecurityModeCommand"],
        ["RRC-SystemInformation", "RRC-UECapabilityReq"],
        ["RRC-SystemInformation", "RRC-CounterCheck"],
        ["RRC-SystemInformation", "RRC-Paging"],
        ["RRC-Setup", "RRC-MIBSIB1"],
        ["RRC-Setup", "RRC-SystemInformation"],
        ["RRC-Setup", "RRC-Setup"],
        ["RRC-Setup", "RRC-Reject"],
        ["RRC-Setup", "RRC-Reconfiguration"],
        ["RRC-Setup", "RRC-Resume"],
        ["RRC-Setup", "RRC-Reestablishment"],
        ["RRC-Setup", "RRC-SecurityModeCommand"],
        ["RRC-Setup", "RRC-UECapabilityReq"],
        ["RRC-Setup", "RRC-CounterCheck"],
        ["RRC-Setup", "RRC-Paging"],
        ["RRC-Reject", "RRC-MIBSIB1"],
        ["RRC-Reject", "RRC-SystemInformation"],
        ["RRC-Reject", "RRC-Setup"],
        ["RRC-Reject", "RRC-Reject"],
        ["RRC-Reject", "RRC-Reconfiguration"],
        ["RRC-Reject", "RRC-Resume"],
        ["RRC-Reject", "RRC-Reestablishment"],
        ["RRC-Reject", "RRC-SecurityModeCommand"],
        ["RRC-Reject", "RRC-UECapabilityReq"],
        ["RRC-Reject", "RRC-CounterCheck"],
        ["RRC-Reject", "RRC-Paging"],
        ["RRC-Reconfiguration", "RRC-MIBSIB1"],
        ["RRC-Reconfiguration", "RRC-SystemInformation"],
        ["RRC-Reconfiguration", "RRC-Setup"],
        ["RRC-Reconfiguration", "RRC-Reject"],
        ["RRC-Reconfiguration", "RRC-Reconfiguration"],
        ["RRC-Reconfiguration", "RRC-Resume"],
        ["RRC-Reconfiguration", "RRC-Reestablishment"],
        ["RRC-Reconfiguration", "RRC-SecurityModeCommand"],
        ["RRC-Reconfiguration", "RRC-UECapabilityReq"],
        ["RRC-Reconfiguration", "RRC-CounterCheck"],
        ["RRC-Reconfiguration", "RRC-Paging"],
        ["RRC-Resume", "RRC-MIBSIB1"],
        ["RRC-Resume", "RRC-SystemInformation"],
        ["RRC-Resume", "RRC-Setup"],
        ["RRC-Resume", "RRC-Reject"],
        ["RRC-Resume", "RRC-Reconfiguration"],
        ["RRC-Resume", "RRC-Resume"],
        ["RRC-Resume", "RRC-Reestablishment"],
        ["RRC-Resume", "RRC-SecurityModeCommand"],
        ["RRC-Resume", "RRC-UECapabilityReq"],
        ["RRC-Resume", "RRC-CounterCheck"],
        ["RRC-Resume", "RRC-Paging"],
        ["RRC-Reestablishment", "RRC-MIBSIB1"],
        ["RRC-Reestablishment", "RRC-SystemInformation"],
        ["RRC-Reestablishment", "RRC-Setup"],
        ["RRC-Reestablishment", "RRC-Reject"],
        ["RRC-Reestablishment", "RRC-Reconfiguration"],
        ["RRC-Reestablishment", "RRC-Resume"],
        ["RRC-Reestablishment", "RRC-Reestablishment"],
        ["RRC-Reestablishment", "RRC-SecurityModeCommand"],
        ["RRC-Reestablishment", "RRC-UECapabilityReq"],
        ["RRC-Reestablishment", "RRC-CounterCheck"],
        ["RRC-Reestablishment", "RRC-Paging"],
        ["RRC-SecurityModeCommand", "RRC-MIBSIB1"],
        ["RRC-SecurityModeCommand", "RRC-SystemInformation"],
        ["RRC-SecurityModeCommand", "RRC-Setup"],
        ["RRC-SecurityModeCommand", "RRC-Reject"],
        ["RRC-SecurityModeCommand", "RRC-Reconfiguration"],
        ["RRC-SecurityModeCommand", "RRC-Resume"],
        ["RRC-SecurityModeCommand", "RRC-Reestablishment"],
        ["RRC-SecurityModeCommand", "RRC-SecurityModeCommand"],
        ["RRC-SecurityModeCommand", "RRC-UECapabilityReq"],
        ["RRC-SecurityModeCommand", "RRC-CounterCheck"],
        ["RRC-SecurityModeCommand", "RRC-Paging"],
        ["RRC-UECapabilityReq", "RRC-MIBSIB1"],
        ["RRC-UECapabilityReq", "RRC-SystemInformation"],
        ["RRC-UECapabilityReq", "RRC-Setup"],
        ["RRC-UECapabilityReq", "RRC-Reject"],
        ["RRC-UECapabilityReq", "RRC-Reconfiguration"],
        ["RRC-UECapabilityReq", "RRC-Resume"],
        ["RRC-UECapabilityReq", "RRC-Reestablishment"],
        ["RRC-UECapabilityReq", "RRC-SecurityModeCommand"],
        ["RRC-UECapabilityReq", "RRC-UECapabilityReq"],
        ["RRC-UECapabilityReq", "RRC-CounterCheck"],
        ["RRC-UECapabilityReq", "RRC-Paging"],
        ["RRC-CounterCheck", "RRC-MIBSIB1"],
        ["RRC-CounterCheck", "RRC-SystemInformation"],
        ["RRC-CounterCheck", "RRC-Setup"],
        ["RRC-CounterCheck", "RRC-Reject"],
        ["RRC-CounterCheck", "RRC-Reconfiguration"],
        ["RRC-CounterCheck", "RRC-Resume"],
        ["RRC-CounterCheck", "RRC-Reestablishment"],
        ["RRC-CounterCheck", "RRC-SecurityModeCommand"],
        ["RRC-CounterCheck", "RRC-UECapabilityReq"],
        ["RRC-CounterCheck", "RRC-CounterCheck"],
        ["RRC-CounterCheck", "RRC-Paging"],
        ["RRC-Paging", "RRC-MIBSIB1"],
        ["RRC-Paging", "RRC-SystemInformation"],
        ["RRC-Paging", "RRC-Setup"],
        ["RRC-Paging", "RRC-Reject"],
        ["RRC-Paging", "RRC-Reconfiguration"],
        ["RRC-Paging", "RRC-Resume"],
        ["RRC-Paging", "RRC-Reestablishment"],
        ["RRC-Paging", "RRC-SecurityModeCommand"],
        ["RRC-Paging", "RRC-UECapabilityReq"],
        ["RRC-Paging", "RRC-CounterCheck"],
        ["RRC-Paging", "RRC-Paging"],
    ]

    # Start the timer
    curr_time = time.time()

    # Call our running example
    xs = run_trace_batch(
        100,
        create_nr_context("./data/traces/ueransim.yaml"),
        input_traces * 10,
    )

    logger.warning(
        f"\nTime: {time.time() - curr_time} (avg: {(time.time() - curr_time) / len(xs)})"
    )

    restup = zip(xs, input_traces)
    for x, input in restup:
        logger.info(f"Result: {input} -> {x}")

    logger.warning("Done :)")


def trace_playback(config_path: str) -> List[str]:

    # Initialize the UE from the config file
    config = JmpTraceConfig.from_file(config_path)
    ue = NRContext.from_config(config=config)
    debug = True

    # Debug
    ue.show_cryptographic_context()

    # Select shim based on the config
    ue_shim = None

    # Use unified shim for emulated basebands
    if config.target.shim_adapter in  ["UERANSIM", "SRS", "OAI"]:
        # Create UERANSIM server and start it
        ue_shim = SoftwareBaseBand(
            bin_path=config.target.binary,
            debug_external=True,
        )
    elif config.target.shim_adapter == "quectel":
        ue_shim = QuectelBaseBand(
            bin_path=config.target.binary,
            c_based_dir="/data/94_cots_targets/quectel/c-based",
            parse_logs_py="/data/94_cots_targets/quectel/c-based/parse_logs.py",
            spipe_dev = "/dev/spipe_lte14",
            ready_timeout = 40.0,
            should_compute_shmem_constant = True,
            max_log_lines = 500,
        )
    else:
        raise ValueError(f"Unknown shim: {config.target.shim}")

    # Collect output
    res = []

    # Now, the UE shim can start
    # And we follow the actions in the config file
    if not ue_shim.start():
        logger.error("Could not start the shim")
        raise ValueError("Could not start the shim")
    else:
        logger.info("Shim started")

    # Show the actions
    logger.info("+++++++++++++ TPB Actions +++++++++++++")

    # Go over all the actions
    for action in config.actions:
        logger.info(f"{action}")

        if action.direction == "in":  # UL
            # Tuple[bytes, int]
            expect_reveived = len(action.messages)
            received = 0

            # for msg in action.messages: - omit actual counting
            while True:
                # We expect at least a "heartbeat"
                pl, ch = ue_shim.recv(0.01)

                # Heartbeat message boundary
                if ch == -2:
                    break

                # We have a packet
                if ch != -1 and ch < 8:
                    print(f"PACKET: ch={ch} pl={pl}")
                    recv_type = handle_ul_rrc(ue, pl, ch)
                    res.append(recv_type)

                    if config.target.safe_mode:
                        # Check if the received message is as expected
                        if received >= expect_reveived:
                            raise ValueError("Received more packets than expected")

                        # Check the type
                        exp_type = action.messages[received].to_str()
                        if recv_type != exp_type:
                            logger.info(
                                f"Received: {recv_type}, expected: {exp_type} -- abort"
                            )
                            raise ValueError("Received message is not as expected")

                    # Increment the counter
                    received += 1

            if (not debug) and received != expect_reveived:
                break

            logger.info("============ RECV COMPLETE ============")
            if (not debug) and received != expect_reveived:
                raise ValueError(
                    f"Expected {expect_reveived} packets, but received {received}"
                )

        elif action.direction == "out":  # DL
            # Construct a packet
            for i, msg in enumerate(action.messages):
                msg_pl, ch, _ = build_pack_rec(ue, msg)
                islast = i == len(action.messages) - 1

                if not ue_shim.send(msg_pl, ch, islast):
                    raise ValueError("Could not send the message")

        else:
            raise ValueError(f"Unknown direction: {action.direction}")

    logger.info("+++++++++++++ Done +++++++++++++")
    ue_shim.stop()

    return res


def poc_playback(
    path: str, ue_ctx_path: str, driver: str, parallel: bool, is_nr: bool = True
) -> None:

    # Load the trace array from file
    trace_arr = None
    with open(path, "r") as file:
        trace_arr = json.load(file)

    if trace_arr is None:
        raise ValueError("Could not load the trace array")

    # Create the contexts
    if is_nr:
        ue = create_nr_context(ue_ctx_path)
        ue.show_cryptographic_context()
    else:
        ue = create_lte_context(ue_ctx_path)
        ue.show_cryptographic_context()

    if not parallel:
        logger.warning("Single run")
        x = run_trace(ue, trace_arr, debug=True, driver=driver)
        print(f"Got: {x}")
    else:
        logger.warning("Parallel run")
        x = run_trace_batch(
            100, ue, [trace_arr] * 530, driver=driver
        )

        # check consistency: no two runs should be different
        for i in range(1, len(x)):
            if x[i] != x[i - 1]:
                logger.error(f"Consistency error at {i}: {x[i]} != {x[i-1]}")
                logger.error(f"All results: {x}")
                exit()

        logger.warning("Consistency check passed")
        logger.warning(f"Got: {x[0]}")


if __name__ == "__main__":
    # res = trace_playback()
    # logger.info(f"Output trace: {res}")

    # Parse the arguments (config file path)
    parser = ArgumentParser()
    # Default config file and -c flag
    parser.add_argument(
        "-c", "--config", help="Path to config file", default=TRACE_PATH
    )
    parser.add_argument(
        "-t",
        "--trace",
        help="Path to trace file",
        # default="./data/traces/bugs/UERANSIM-EAP.json",
    )
    parser.add_argument(
        "-e", "--example", help="Run the example trace test", action="store_true"
    )
    parser.add_argument(
        "-g", "--debug-level", help="Set the debug level", default="INFO"
    )
    parser.add_argument(
        "--parallel",
        help="Run many parallel runs for consistency testing",
        action="store_true",
        default=False,
    )
    parser.add_argument("-d", "--driver", help="Set the driver", default="UERANSIM")
    parser.add_argument("-l", "--lte", help="Mode: LTE instead of NR", action="store_true", default=False)
    args = parser.parse_args()

    # Set the debug level
    logger.setLevel(args.debug_level)

    if args.example:
        logger.critical(f"Running example trace test")
        trace_test()
    elif args.trace:
        logger.critical(f"Running PoC for {'LTE' if args.lte else 'NR'} playback with trace: {args.trace}")
        poc_playback(args.trace, args.config, args.driver, args.parallel, is_nr= not args.lte)
    else:
        logger.critical(f"Running standard trace test")
        trace_playback(args.config)
