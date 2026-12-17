import operator
import threading
from typing import List, Tuple, Optional, Dict, Any
from functools import reduce
from concurrent.futures import ThreadPoolExecutor
import queue
import math
import time

from NR.RRC.handler import handle_ul_rrc

from context.nrue import NRContext
from context.lteue import LTEContext

from config.trace_cfg import JmpTraceConfig
from config.lte_trace_cfg import LTEJmpTraceConfig
from config.log_cfg import logger
from shim.abstract_shim import AbstractShim, ShimStatus
from shim.adb import get_serial_ids
from shim.software_baseband import SoftwareBaseBand
from shim.quectel_baseband import QuectelBaseBand

from LTE.RRC.generator import gen_rrc as gen_rrc_lte
from LTE.NAS.ESM.generator import gen_nas_esm
from LTE.NAS.EMM.generator import gen_nas_emm

from NR.RRC.generator import gen_rrc
from NR.NAS.SM.generator import gen_nas_sm
from NR.NAS.MM.generator import gen_nas_mm
from context.ue import Context

import ast

def create_nr_context(path: str) -> NRContext:
    # Load default config
    # logger.info("Loading config from", path)
    config = JmpTraceConfig.from_file(path)

    return NRContext.from_config(config=config)


def create_lte_context(path: str) -> LTEContext:
    config = LTEJmpTraceConfig.from_file(path)

    return LTEContext.from_config(config=config)


adb_in_use = set()
adb_lock = threading.Lock()

def get_adb_sid():
    while True:
        sids = set(get_serial_ids())

        with adb_lock:
            free = list(sids - adb_in_use)
            if free:
                sid = free[0]
                adb_in_use.add(sid)
                return sid

        logger.warning("No free ADB devices available; waiting...")
        time.sleep(2)

def release_adb_sid(sid):
    if sid is None:
        return

    with adb_lock:
        adb_in_use.discard(sid)


CACHE_PATH = "/data/intermediate_learner_cache.txt"

def parse_left_trace(s: str) -> list[str]:
    s = s.strip()

    if not (s.startswith("[") and s.endswith("]")):
        return []

    inner = s[1:-1].strip()
    if not inner:
        return []

    return [x.strip() for x in inner.split(",")]



def lookup_cached_trace(trace: list[str]) -> list[str] | None:
    try:
        with open(CACHE_PATH, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()

                if " -> " not in line:
                    continue

                left, result_s = line.split(" -> ", 1)

                cached_trace = parse_left_trace(left)
                needle = [str(x).strip() for x in trace]

                # logger.info(f"{cached_trace} -> looking for {trace}")

                if cached_trace == needle:
                    result = ast.literal_eval(result_s)
                    # logger.warn(f"HEY: {trace} -> {result}")
                    if isinstance(result, list):
                        return result

    except FileNotFoundError:
        return None

    return None

def run_trace_batch(
    workers: int,
    ue_ctx: NRContext,
    traces: List[List[str]],
    driver: str = "UERANSIM",
    consistency_factor: int = 3,
) -> List[str]:
    use_adb = driver.lower() == "quectel"

    # Quectel, need to distinguish based on ADB serial usb port names
    if use_adb:
        sids = get_serial_ids()
        logger.critical(f"Quectel: initial available ADB devices: {sids}")

        if sids:
            # we have 4 devices for now
            workers = min(workers, len(set(sids)), 3)

    logger.critical(f"Using {workers} workers")

    # Create a thread pool
    with ThreadPoolExecutor(max_workers=workers) as executor:
        # In order to maintain consistency, we do a majority vote of `consistency_factor` runs
        # I.e. we create a dictionary with the input trace as key and the outputs as values
        all_traces = []
        for trace in traces:
            all_traces.extend([trace] * consistency_factor)

        completed_tasks = 0
        total_tasks = len(all_traces)
        lock = threading.Lock()

        # Every worker runs on his own port
        def dispatch_to_worker(arg):
            nonlocal completed_tasks

            # We dont want to mess up the original context
            fresh_ctx = ue_ctx.copy()
            
            result = None
            while result is None:
                adb_worker_sid = get_adb_sid() if use_adb else None

                try:
                    cached_result = lookup_cached_trace(arg)
                    if use_adb and cached_result is not None:
                        result = cached_result
                        # logger.warning(f"Using cached result: {cached_result}")
                    else:
                        result = run_trace(
                            fresh_ctx,
                            arg,
                            driver=driver,
                            serial_id=adb_worker_sid,
                        )
                except Exception as e:
                    logger.warning(f"Trace failed on {adb_worker_sid}, retrying: {e}")
                    result = None
                    time.sleep(2)
                finally:
                    if use_adb:
                        release_adb_sid(adb_worker_sid)

            with lock:
                with open("/data/run-learner.txt", "a", encoding="utf-8") as f:
                    f.write(f"{arg} -> {result} [{adb_worker_sid}]\n")
                completed_tasks += 1
                print(
                    f"\rProgress: {completed_tasks}/{total_tasks} tasks completed ({(completed_tasks / total_tasks) * 100:.2f}%)",
                    end="",
                )

            return result

        # Submit tasks to the executor
        futures = [executor.submit(dispatch_to_worker, trace) for trace in all_traces]

        run_results = [future.result() for future in futures]
        trace_results = []

        # Now we map the results to the traces
        # But we have to maintain the order of the input traces
        for i in range(len(traces)):
            # Get subresults for the trace
            subresults = run_results[
                i * consistency_factor : (i + 1) * consistency_factor
            ]

            # Get majority vote
            is_major, most_common = get_trace_majority_vote(subresults)

            # Rerun the trace for 2x the consistency factor
            while not is_major:
                logger.warning(f"Flaky trace {i}: {traces[i]}")
                logger.warning(f"Flaky results {i}: {subresults}")

                rerun_input = [traces[i]] * 2 * consistency_factor
                reruns_futures = [
                    executor.submit(dispatch_to_worker, trace) for trace in rerun_input
                ]

                reruns = [future.result() for future in reruns_futures]
                is_major, most_common = get_trace_majority_vote(reruns)

            # Append the majority vote (must be verified)
            trace_results.append(most_common)

        logger.warning("\nAll tasks completed")
        return trace_results


# We do a majority vote of the traces
# Input: List of Strings (trace results for one query)
# Output: Single string (majority vote) if majority is over floor(5/6)
def get_trace_majority_vote(trace_results: List[List[str]]) -> List[str]:
    trace_runs = {}
    consistency_factor = len(trace_results)
    required = math.ceil(consistency_factor * 5 / 6)

    for trace in trace_results:
        run_res = tuple(trace)

        if trace_runs.get(run_res) is None:
            trace_runs[run_res] = 1
        else:
            trace_runs[run_res] += 1

    # Get the most common result
    most_common = max(trace_runs, key=trace_runs.get)
    most_common_cnt = trace_runs[most_common]

    if most_common_cnt < required:
        return False, []

    return True, list(most_common)


def run_ueransim_trace_batch_seq(
    ue_ctx: NRContext, traces: List[List[str]]
) -> List[List[str]]:
    resl = []
    for i, trace in enumerate(traces):
        res = run_trace(ue_ctx, trace)

        if res is not None:
            resl.append(res)
            logger.info(f"{i}: {trace}: {res}")

    return resl


# For a trace we have to setup a couple things:
# - A UE shim must be started (*!*)
# - We have to get a UE context
# - We have to get the trace (list of actions)
# Warn: type annotation is not correct (List[str]) but we also consider debug
def run_trace(
    ue_ctx: Context,
    trace: List[str],
    debug: bool = False,
    driver: str = "UERANSIM",
    serial_id: str = ""
) -> Optional[list]:

    # Quectel: select any modem that is available via ADB
    if driver.lower() == "quectel" and serial_id == "":
        sids = get_serial_ids()
        if 0 >= len(sids):
            raise RuntimeError("Quectel: No devices available")

        serial_id = sids[0]
        print(f"Randomly picked: {serial_id} for test w/ unspecified instance!")

    # Select shim based on the config
    # logger.warn(f"Using path: {ue_ctx.bin_path}")
    ue_shim = create_ue_handle(
        driver=driver, debug=debug, trace=trace, bin_path=ue_ctx.bin_path, serial_id=serial_id
    )
    is_nr = isinstance(ue_ctx, NRContext)

    # Now, the UE shim can start
    if not ue_shim.start():
        # Fail early to avoid inconsistencies
        print("Could not start UE!")
        return None

    # Show the actions
    msgs_obj: List[JmpTraceConfig.Message] = [
        JmpTraceConfig.Message.from_str(el) for el in trace
    ]

    # Functional <3
    msgs = reduce(
        operator.add,
        map(
            lambda x: (
                [
                    JmpTraceConfig.Message(
                        ("LTE" if not is_nr else "") + "RRC", "MIB", []
                    ),
                    JmpTraceConfig.Message(
                        ("LTE" if not is_nr else "") + "RRC", "SIB1", []
                    ),
                ]
                if x.type == "MIBSIB1"
                else [x]
            ),
            msgs_obj,
        ),
        [],
    )

    out_msgs = []

    logger.debug("+++++++++++++ RT Actions +++++++++++++")
    try:
        for i, msg in enumerate(msgs):
            # Perform one action and then get the output (none = timeout)
            msg_pl, ch, inf = (
                build_pack_rec(ue_ctx, msg)
                if is_nr
                else build_pack_rec_lte(ue_ctx, msg)
            )
            logger.debug(f"[-->] <{msg.to_str()}> on ch: {ch}")

            is_last_msg = i == len(msgs) - 1
            if not ue_shim.send(msg_pl, ch, is_last_msg, is_nr=is_nr):
                return None

            # Set the flags - invariant that they must be handled
            ue_shim.done = False

            # Get a message from our shim
            out_msg, out_payload = ue_shim.recv_msg(ue_ctx)

            # Special case: we dont model MIB, only the tuple (MIB,SIB1)
            if msg.type == "MIB" and msg.prot == "RRC":
                continue

            # LTE: we have the quatrupel (MIB, SIB1, SIB2, SIB3)
            # Only account for the last one,as this one will be our initiator
            if msg.type in ["MIB", "SIB1", "SIB2"] and msg.prot == "LTERRC":
                continue

            out_msgs.append(out_msg)

        logger.debug("+++++++++++++ Done +++++++++++++")

    except Exception as e:
        import traceback
        logger.error(f"Error in executing trace: {e}\n[TRACE]: {repr(trace)}\n{traceback.format_exc()}")
        return None

    finally:
        ue_shim.stop()


    if driver.lower() == "quectel":
        # Quectel: sometimes is does not want to talk to us
        if all(x == "ε" for x in out_msgs):
            logger.error("Resetting due to epsilon-only run")
            ue_shim._reboot_and_wait_for_adb()
            return None

        # And sometimes it does just fail us..
        # so check for expected setup msg we should always see
        first_msg = out_msgs[0]

        if not( "[0:0-1]" in first_msg
            and "[201:0-5]" in first_msg
            and ("[200:0-5]" in first_msg or "[200:0-1]" in first_msg)):
            return None


    # Put something here, otherwise the learner cannot handle it
    if ue_shim.invalid:
        return None

    if debug:
        out_buf = ue_shim.buf
        del ue_shim
        return out_msgs, out_buf
    else:
        del ue_shim
        return out_msgs


def create_ue_handle(
    driver="UERANSIM", debug=False, trace=None, bin_path="", serial_id=""
) -> AbstractShim:
    if driver.lower() == "quectel":
        return QuectelBaseBand(
            bin_path=bin_path,
            c_based_dir="/data/94_cots_targets/quectel/c-based",
            parse_logs_py="/data/94_cots_targets/quectel/c-based/parse_logs.py",
            spipe_dev = "/dev/spipe_lte14",
            ready_timeout = 40.0,
            should_compute_shmem_constant = True,
            max_log_lines = 500,
            serial_id = serial_id,
        )
    else:
        return SoftwareBaseBand(bin_path=bin_path, debug_external=debug, trace=trace)


def build_pack_rec_lte(
    ue: LTEContext, message_def: LTEJmpTraceConfig.Message
) -> Tuple[bytes, int]:
    rrc_ch = None

    if message_def.nested is not None:
        built_pacs = [build_pack_rec_lte(ue, msg)[0] for msg in message_def.nested]

    if message_def.prot == "*":
        raise NotImplementedError("Cannot create a wildcard packet")
    elif message_def.prot == "LTERRC":
        if len(built_pacs) > 1:
            raise ValueError("RRC can have only one nested packet")

        inner_payl = b"" if len(built_pacs) == 0 else built_pacs[0]
        msg, rrc_ch = gen_rrc_lte(ue, message_def.type, inner_payl)

    elif message_def.prot == "EMM":
        if len(built_pacs) > 1:
            raise ValueError("EMM can have only one nested packet")

        inner_payl = b"" if len(built_pacs) == 0 else built_pacs[0]
        msg = gen_nas_emm(ue, message_def.type, inner_payl)

    elif message_def.prot == "ESM":
        if len(built_pacs) > 1:
            raise ValueError("ESM can have only one nested packet")

        inner_payl = b"" if len(built_pacs) == 0 else built_pacs[0]
        msg = gen_nas_esm(ue, message_def.type)

    else:
        raise ValueError(f"Mode of protocol definition not handled: {message_def.prot}")

    if rrc_ch is not None and message_def.prot == "LTERRC":
        return msg, rrc_ch
    elif message_def.prot != "LTERRC":
        return msg, None
    else:
        raise ValueError("Channel must be set - did you forget an enclosing LTERRC?")


def build_pack_rec(
    ue: NRContext, message_def: JmpTraceConfig.Message, built_metas: Dict[str, Any] = None
) -> Tuple[bytes, dict, int]:
    # Set the channel to none
    # It must be set by the end of the function
    # if we are dealing with RRC (others do not have a channel)
    rrc_ch = None
    
    if built_metas is None:
        built_metas = {}

    # Recursively go into the packet definition
    # and create a packet
    if message_def.nested is not None:
        # Recursively go into the nested packet
        # -> We have a list of packets, so we need to do
        # -> the recursive call for each packet in the list
        # -> the nested packets *cannot* be RRC, so lets ignore the channel
        nested_results = [build_pack_rec(ue, msg, built_metas) for msg in message_def.nested]
        # Unpack once; do not overwrite built_metas with a list
        built_pacs   = [res[0] for res in nested_results]
        nbuilt_metas = [res[2] for res in nested_results]

        # merge nested built_metas into current one
        for m in nbuilt_metas:
            if m:
                built_metas.update(m)

    else:
        built_pacs = []

    # We reached the base case - build the packet
    if message_def.prot == "*":
        raise NotImplementedError("Cannot create a wildcard packet")
    elif message_def.prot == "RRC":
        if len(built_pacs) > 1:
            raise ValueError("RRC packet cannot have more than one nested packet")

        if len(built_pacs) == 0:
            built_pac = None
        else:
            built_pac = built_pacs[0]

        # Radio resource control
        msg, jval, rrc_ch = gen_rrc(ue, message_def.type, built_pac)
        # logger.debug(f"JVAL: {jval}")
        built_metas["rrc"] = jval
        # Raw bytes of THIS layer, so a caller can seed/fuzz each layer separately instead
        # of only seeing the flattened PDU (see gen_seeds / basescope_content Message).
        built_metas["rrc_bytes"] = bytes(msg)

    elif message_def.prot == "MM":
        if len(built_pacs) > 1:
            raise ValueError("NAS-MM packet cannot have more than one nested packet")

        # A stupid hack is to assume that the payload container is always of SM type
        # While this is generally not true, it is a simplification for now
        # Fuzzing however, keeps track of this, as packets are generally filled :)

        if len(built_pacs) == 0:
            payload_container = None
        else:
            payload_container = built_pacs[0]

        # Mobility management
        msg, msg_st = gen_nas_mm(ue, message_def.type, payload_container)
        built_metas["nas"] = msg_st
        built_metas["mm_bytes"] = bytes(msg)   # this layer's raw bytes (see rrc_bytes)
    elif message_def.prot == "SM":
        if len(built_pacs) > 0:
            raise ValueError("NAS-MM packet cannot have nested packets")

        # Session management
        msg = gen_nas_sm(ue, message_def.type)
        built_metas["sm_bytes"] = bytes(msg)   # this layer's raw bytes (see rrc_bytes)
    else:
        raise ValueError(f"Mode of protocol definition not handled: {message_def.prot}")

    if rrc_ch is not None and message_def.prot == "RRC":
        return msg, rrc_ch, built_metas
    elif message_def.prot != "RRC":
        return msg, None, built_metas
    else:
        raise ValueError("Channel must be set - did you forget an enclosing RRC?")
