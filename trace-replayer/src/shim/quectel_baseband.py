"""
Quectel Shim
"""

import binascii
import os
import struct
import subprocess
import tempfile
import time
from typing import List, Tuple
from collections import defaultdict, deque
import signal
import shlex
import threading

import shim.adb as adb

from config.log_cfg import logger
from shim.abstract_shim import ShimStatus, AbstractShim
from context.ue import Context
from context.nrue import NRContext
from NR.RRC.handler import handle_ul_rrc as nr_ul_rrc
from LTE.RRC.handler import handle_ul_rrc as lte_ul_rrc
from NR.RRC.generator import RRCChannel


LAYER_DLSCH = 0x1
LAYER_PCCH = 0x2
LAYER_CCCH = 0x3
LAYER_DCCH = 0x4

HDR_FMT = "<IIIII"
HDR_LEN = struct.calcsize(HDR_FMT)

U32 = "<I"
U32_LEN = 4
def align4(n: int) -> int:
    return (n + 3) & ~3

class QuectelBaseBand(AbstractShim):
    trace: List[str]
    died: bool
    invalid: bool
    buf: bytes
    serial: str

    def __init__(
        self,
        bin_path: str,
        c_based_dir: str, # required for making things work!
        parse_logs_py: str, # we have to give this too...
        trace: List[str] = None, # Debug 
        spipe_dev: str = "/dev/spipe_lte14", # I guess this shuold be fine
        ready_timeout: float = 40.0,
        should_compute_shmem_constant: bool = False,
        ready_log: str = "@@@@HALO auth_send finished",
        assert_log: str = "[ASSERT]",
        max_log_lines: int = 500,
        serial_id: str = "",
    ):
        self.trace = trace
        self.died = False
        self.running = False
        self.invalid = False

        # nice sw engineerign :relief:
        self.start_script = bin_path
        self.parse_logs_py = parse_logs_py
        self.ready_log = ready_log
        self.assert_log = assert_log
        self.ready_timeout = ready_timeout
        self.should_compute_shmem_constant = should_compute_shmem_constant

        self.log_proc = None
        self.log_thread = None
        self.log_ready = threading.Event()
        self.log_assert = threading.Event()
        self.log_lines = deque(maxlen=max_log_lines)
        self.serial = None if serial_id == "" else serial_id

        self.c_based_dir = c_based_dir
        self.spipe_dev = spipe_dev
        self.ready_timeout = ready_timeout

        self.state_off = 0
        self.outgoing_off = 0
        self.pending_tx_done = False
        self.crash_file = "/tmp/crash_detected"

        self.pdcp_global_count = 0
        self.const = {}
        self.buf = b""

    def start(self):
        if self.should_compute_shmem_constant:
            self.const = self._resolve_shmem_constants()

        max_retries = 3
        attempt = 0
        success = False
        while attempt < max_retries and not success:
            try:

                self.log_ready.clear()
                self.log_assert.clear()

                # Start monitor before start script so we do not miss the ready line.
                self._stop_log_monitor()
                # TODO: make this be called as a lib in another thread...
                self._start_log_monitor()

                if self.start_script:
                    cmd = [self.start_script]

                    # Need to use specific device
                    if self.serial is not None:
                        cmd.append(self.serial)

                    subprocess.run(
                        cmd,
                        stderr=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        check=True,
                    )

                if not self.log_ready.wait(timeout=self.ready_timeout):
                    raise RuntimeError("Quectel baseband did not become ready")

                if os.getenv("COVERAGEINSTR"):
                    self.reset_cov_map()
                    self.init_cov_map()

                    # hdr = self.read_cov_hdr()
                    # logger.debug(f"This is the hdr {hdr}")

                self.running = True
                self._clear_outgoing()
                success = True

            except Exception as e:
                attempt += 1

                self._stop_log_monitor()
                logger.error("Stopped logging thread")

                # Sanity
                if attempt >= 1:
                    self._reboot_and_wait_for_adb(timeout=50)

                # Game over...
                if attempt >= max_retries:
                    # Send message via telegram here
                    logger.fatal(f"Failed after {max_retries} attempts starting baseband: {e}")
                    logger.error("Quectel baseband did not become ready after retries")
                    self.stop()
                    return False


        # Always clear crash_detected upon start..
        _ = adb.shell("rm -f /tmp/crash_detected", sid=self.serial)

        return True

    def _reboot_and_wait_for_adb(self, timeout: float = 50.0) -> bool:
        logger.error(f"Rebooting Quectel device after shim death or weird stuff... ({self.serial})")

        self._stop_log_monitor()

        try:
            _ = adb.shell("rreboot.sysvinit", sid=self.serial)

            # Wait for the shitbox to go off
            time.sleep(5)
        except Exception as e:
            logger.error(f"Failed to issue rreboot.sysvinit: {e}")

        deadline = time.monotonic() + timeout

        while time.monotonic() < deadline:
            try:
                out = adb.shell("echo ADB_READY", sid=self.serial)
                if "ADB_READY" in out:
                    logger.error(f"ADB is reachable again after reboot ({self.serial})")
                    break
            except Exception:
                pass

            time.sleep(1.0)
        else:
            logger.error(f"ADB did not come back after reboot ({self.serial})")
            return False

        # Clear crash marker after reboot (i knwo it is tmpfs but whatever)
        try:
            _ = adb.shell("rm -f /tmp/crash_detected", sid=self.serial)
        except Exception:
            pass

        # Restart log collection.
        self.log_ready.clear()
        self.log_assert.clear()
        self._start_log_monitor()

        return True


    def _start_log_monitor(self):
        if self.log_proc is not None:
            return

        adb_cmd = "adb"

        if self.serial is not None:
            adb_cmd += f" -s {shlex.quote(self.serial)}"

        cmd = (
            f"{adb_cmd} shell 'tail -n 0 -F /var/volatile/slog.log' "
            f"| python3 {shlex.quote(self.parse_logs_py)} -"
        )

        self.log_proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            shell=True,
            preexec_fn=os.setsid,
            bufsize=1,
        )

        def monitor():
            while True:
                if self.log_proc.poll() is not None:
                    break

                line = self.log_proc.stdout.readline()
                if not line:
                    time.sleep(0.01)
                    continue

                line = line.rstrip()
                self.log_lines.append(line)
                # logger.debug(f"[modem-log] {line}")

                if self.ready_log in line:
                    # logger.error(f"Quectel READY LINE SEEN {line}")
                    time.sleep(1)
                    self.log_ready.set()

                if self.assert_log in line:
                    self.died = True
                    self.log_assert.set()
                    self._mark_dead(f"Quectel modem ASSERT detected ({self.serial})")

        self.log_thread = threading.Thread(target=monitor, daemon=True)
        self.log_thread.start()


    def _stop_log_monitor(self):
        if self.log_proc is not None:
            try:
                os.killpg(os.getpgid(self.log_proc.pid), signal.SIGTERM)
            except Exception:
                pass

            try:
                self.log_proc.wait(timeout=1.0)
            except Exception:
                try:
                    os.killpg(os.getpgid(self.log_proc.pid), signal.SIGKILL)
                except Exception:
                    pass

        if self.log_thread and self.log_thread.is_alive():
            self.log_thread.join(timeout=1.0)

        self.log_proc = None
        self.log_thread = None


    def _recent_modem_log(self) -> str:
        return "\n".join(self.log_lines)


    def stop(self):
        self.running = False
        self._stop_log_monitor()
        if os.getenv("COVERAGEINSTR"):
            self.reset_cov_map()
            self.init_cov_map()

    def send(
        self,
        rrc_pl: bytes,
        rrc_msg_type: int,
        last_msg: bool = False,
        is_nr: bool = True,
    ):
        if not self.running:
            return False

        logger.debug(f"rrc_msg_type={rrc_msg_type}")

        # Do some scuffed mapping
        layer, srb_id, count_pdcp = self._rrc_channel_to_layer(rrc_msg_type)

        # Get payload
        payload = self._build_rrc_inject_pl(
            src_layer=layer,
            srb_id=srb_id,
            should_count_pdcp=count_pdcp,
            payload=rrc_pl,
        )

        logger.warning(
            f"[--> Quectel] ch={rrc_msg_type} layer={layer} "
            f"srb={srb_id} len={len(rrc_pl)} pl={binascii.hexlify(rrc_pl)}"
        )

        self._write_modem_mem_bytes(self.const["INGOING_MESSAGE_ADDR"], payload)

        # I guess we need probably both pre- and post-hooks...
        # self._do_extra_stuff_before_inject(rrc_msg_type, layer, srb_id)

        # ugly hack to handle sib1
        if layer == LAYER_DLSCH:
            self.send_unsol_phy_sync_result_ind()
        else:
            self.send_injected_rrc_msg()
            self._do_extra_stuff_after_inject(rrc_msg_type, layer, srb_id)

        return True

    send_msg = send

    def _do_extra_stuff_after_inject(self, rrc_msg_type: int, layer: int, srb_id: int):
        # Gotta treat our snowflakes

        # RRCSetup on CCCH / SRB0
        if layer == LAYER_CCCH and srb_id == 0:
            logger.debug("[Quectel extra] send_unsol_tx_rrc_rnti_modify_ind")
            self.send_unsol_tx_rrc_rnti_modify_ind()

            logger.debug("[Quectel extra] send_unsol_tx_rrc_ra_status_ind")
            self.send_unsol_tx_rrc_ra_status_ind()
            return


    def recv(self, timeout: float = 2):
        if self.died:
            return b"", ShimStatus.SHIM_DEAD

        if self._check_crash_file():
            return b"", ShimStatus.SHIM_DEAD

        # if we saw done before, we want to give it now
        # after debouncing the result
        if self.pending_tx_done:
            res = self._try_read_outgoing()
            if res is not None:
                return res

            # reset
            self.pending_tx_done = False
            return b"", ShimStatus.TX_DONE

        deadline = time.monotonic() + timeout

        while self.running and time.monotonic() < deadline:
            # Payl
            res = self._try_read_outgoing()
            if res is not None:
                return res

            # States
            res = self._try_read_state_change()
            if res is not None:
                pl, status = res

                # Debouncing...
                if status == ShimStatus.TX_DONE:
                    for _ in range(2):
                        time.sleep(0.01)

                        late_res = self._try_read_outgoing()
                        if late_res is not None:
                            self.pending_tx_done = True
                            return late_res

                return res

            # Sleep
            time.sleep(0.01)

        # No explicit done signal yet (RRC Q empty), so nothing -> done
        return b"", ShimStatus.TX_DONE

    def recv_msg(self, ue: Context) -> Tuple[str, List[bytes]]:
        out_msg = []
        res_bytes = []

        try:
            while True:
                pl, status = self.recv(2)

                if status >= ShimStatus.OK:
                    ch = status

                    if ch < RRCChannel.OUT_OF_BAND:
                        msg_type_s, rrc_msg, nas_msg = (
                            nr_ul_rrc(ue, pl, ch)
                            if isinstance(ue, NRContext)
                            else lte_ul_rrc(ue, pl, ch)
                        )

                        out_msg.append(msg_type_s)
                        res_bytes.append((msg_type_s, rrc_msg, nas_msg))
                        #logger.debug(f"[<-- Quectel msg] {out_msg}")

                    else:
                        msg_type_s = pl

                        # need to check
                        if ue.collect_out_of_band:
                            out_msg.append(msg_type_s)
                            res_bytes.append(("[S]", None, None))
                            # logger.debug(f"[<-- Quectel] {out_msg}")


                if status == ShimStatus.TX_DONE:
                    break

                if status == ShimStatus.SHIM_DEAD:
                    out_msg = ["🪦"]
                    res_bytes.clear()

                    # Do not reboot here, otherwise things are broken
                    # in the fuzzer..
                    # ok = self._reboot_and_wait_for_adb()
                    # if not ok:
                    #     logger.error("Device recovery failed")

                    break

                if not self.running:
                    raise ValueError("Unexpected shim death")
        finally:
            self._finish_iteration()

        return self._simplify_out(out_msg), res_bytes

    # -------------------------------------------------------------------------
    # Quectel/modem helpers
    # -------------------------------------------------------------------------

    def _resolve_shmem_constants(self) -> dict[str, int]:
        c_based_dir = self.c_based_dir
        if c_based_dir is None:
            raise ValueError("Need c-based dir for shmem addresses")

        cache_path = os.path.join(c_based_dir, ".shmem_constants.cache")

        if os.path.exists(cache_path):
            with open(cache_path, "r", encoding="utf-8") as f:
                raw = f.read()
        else:
            logger.info("Recomputing constants!")

            code = r'''
            #include "proc_shmem.h"
            #include <stdio.h>

            int main() {
                printf(
                    "COV_HDR_ADDR=%llu;"
                    "COV_MAP_ADDR=%llu;"
                    "COV_MAP_END_ADDR=%llu;"
                    "COV_MAGIC=%llu;"
                    "COV_MAP_SIZE=%llu;"
                    "INGOING_MESSAGE_MAGIC_HEADER=%llu;"
                    "INGOING_MESSAGE_ADDR=%llu;"
                    "INGOING_MESSAGE_SIZE=%llu;"
                    "INGOING_MESSAGE_END_ADDR=%llu;"
                    "OUTGOING_MESSAGE_MAGIC_HEADER=%llu;"
                    "OUTGOING_MESSAGE_ADDR=%llu;"
                    "OUTGOING_MESSAGE_SIZE=%llu;"
                    "OUTGOING_MESSAGE_END_ADDR=%llu;"
                    "STATE_VARIABLE_MAGIC_HEADER=%llu;"
                    "STATE_VARIABLE_CHANGE_ADDR=%llu;"
                    "STATE_VARIABLE_CHANGE_SIZE=%llu;"
                    "STATE_VARIABLE_CHANGE_END_ADDR=%llu;"
                    "BASE=%llu;",
                    (unsigned long long)COV_HDR_ADDR,
                    (unsigned long long)COV_MAP_ADDR,
                    (unsigned long long)COV_MAP_END_ADDR,
                    (unsigned long long)MAGIC,
                    (unsigned long long)COV_MAP_SIZE,
                    (unsigned long long)INGOING_MESSAGE_MAGIC_HEADER,
                    (unsigned long long)INGOING_MESSAGE_ADDR,
                    (unsigned long long)INGOING_MESSAGE_SIZE,
                    (unsigned long long)INGOING_MESSAGE_END_ADDR,
                    (unsigned long long)OUTGOING_MESSAGE_MAGIC_HEADER,
                    (unsigned long long)OUTGOING_MESSAGE_ADDR,
                    (unsigned long long)OUTGOING_MESSAGE_SIZE,
                    (unsigned long long)OUTGOING_MESSAGE_END_ADDR,
                    (unsigned long long)STATE_VARIABLE_MAGIC_HEADER,
                    (unsigned long long)STATE_VARIABLE_CHANGE_ADDR,
                    (unsigned long long)STATE_VARIABLE_CHANGE_SIZE,
                    (unsigned long long)STATE_VARIABLE_CHANGE_END_ADDR,
                    (unsigned long long)BASE
                );
            }
            '''

            helper = "/tmp/resolve_shmem_constants"

            _ = subprocess.run(
                ["gcc", "-xc", "-", "-o", helper],
                input=code.encode(),
                cwd=c_based_dir,
                check=True,
            )

            raw = subprocess.check_output([helper]).decode()

            with open(cache_path, "w", encoding="utf-8") as f:
                f.write(raw)

        out: dict[str, int] = {}

        for item in raw.strip().split(";"):
            if not item:
                continue
            k, v = item.split("=")
            out[k.strip()] = int(v.strip())

        logger.debug(
            f"Quectel shmem: IN={hex(out['INGOING_MESSAGE_ADDR'])} "
            + f"OUT={hex(out['OUTGOING_MESSAGE_ADDR'])} "
            + f"BASE={hex(out['BASE'])}"
        )

        return out

    def _write_modem_mem_bytes(self, addr: int, payload: bytes):
        offset = addr - self.const["BASE"]
        payload = bytes(payload)

        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(payload)
            tmp_path = tmp.name

        try:
            adb.push(tmp_path, "/tmp/modem_mem_write", sid=self.serial)

            bs = 1
            while bs <= 0x1000:
                if addr % (bs << 1) != 0:
                    break
                bs <<= 1

            adb.shell(
                f"dd if=/tmp/modem_mem_write bs={bs} "
                f"of=/proc/cptl/modem seek=$(({offset // bs})) 2>/dev/null",
                sid=self.serial
            )
        finally:
            os.remove(tmp_path)

    def _mark_dead(self, reason: str) -> None:
        if self.died:
            return

        self.died = True

        logger.error(f"Quectel shim died: {reason}")
        # logger.error("Recent modem log:")
        # logger.error(self._recent_modem_log())

    def _check_crash_file(self) -> bool:
        out = adb.shell(
            f'if [ -f {self.crash_file} ]; then cat {self.crash_file}; else true; fi',
            sid=self.serial
        )

        if out.strip():
            self._mark_dead(f"{self.crash_file}: {out.strip()}")
            return True

        return False


    def _read_modem_mem(self, addr: int, size: int) -> bytes:
        bs = 4096
        offset = addr - self.const["BASE"]
        block_skip = offset // bs
        block_offset = offset % bs

        total_size = block_offset + size
        block_count = (total_size + bs - 1) // bs

        cmd = (
            f"dd if=/proc/cptl/modem bs={bs} skip={block_skip} count={block_count} "
            f"2>/dev/null | "
            f"dd bs=1 skip={block_offset} count={size} "
            f"> /tmp/modem_mem_read"
        )

        adb.shell(cmd, sid=self.serial)

        # create tmp file that we can pull into
        local_tmp = tempfile.NamedTemporaryFile(delete=False)
        local_tmp_path = local_tmp.name
        local_tmp.close()

        try:
            adb.pull("/tmp/modem_mem_read", local_tmp_path, sid=self.serial)
            data = open(local_tmp_path, "rb").read()
        finally:
            os.remove(local_tmp_path)

        if len(data) != size:
            raise ValueError(f"short modem read: {len(data)} != {size}")

        return data

    def _build_rrc_inject_pl(
        self,
        src_layer: int,
        srb_id: int,
        should_count_pdcp: bool,
        payload: bytes,
    ) -> bytes:
        hdr = struct.pack(
            HDR_FMT,
            self.const["INGOING_MESSAGE_MAGIC_HEADER"],
            src_layer,
            srb_id,
            self.pdcp_global_count,
            len(payload),
        )

        if should_count_pdcp:
            self.pdcp_global_count += 1

        return hdr + payload

    def read_output(self) -> bytes:
        return self._read_modem_mem(
            self.const["OUTGOING_MESSAGE_ADDR"] - 4,
            self.const["OUTGOING_MESSAGE_SIZE"] + 4,
        )


    def read_states(self) -> bytes:
        return self._read_modem_mem(
            self.const["STATE_VARIABLE_CHANGE_ADDR"] - 4,
            self.const["STATE_VARIABLE_CHANGE_SIZE"] + 4,
        )


    def _try_read_state_change(self):
        raw = self.read_states()

        magic, used_words = struct.unpack_from("<II", raw, 0)

        if magic != 0x57473F42:
            return None

        if used_words == 0:
            return None

        if used_words > 0x400:
            return b"", ShimStatus.SHIM_DEAD

        off = 2 * U32_LEN + self.state_off
        end = 2 * U32_LEN + used_words * 4

        if off >= end:
            return None

        # [STATE ; FROM ; TO]
        state_type = struct.unpack_from(U32, raw, off)[0]
        off += U32_LEN

        from_value = struct.unpack_from(U32, raw, off)[0]
        off += U32_LEN

        to_value = struct.unpack_from(U32, raw, off)[0]
        off += U32_LEN

        self.state_off = off - (2 * U32_LEN)

        logger.warning(
            f"[<-- Quectel state] type={hex(state_type)} "
            f"{from_value} -> {to_value}"
        )

        if state_type == 0x9999 and from_value == 1 and to_value == 0:
            logger.warning(f"[<-- Quectel state] TX DONE!!!")

            return b"", ShimStatus.TX_DONE

        if state_type == 0xDEADBAAD:
            self._mark_dead(f"DEAD STATE={state_type}")
            logger.warning(f"[<-- Quectel state] DEAD {state_type} {from_value} {to_value}!!!")
            return b"", ShimStatus.SHIM_DEAD


        return [state_type, from_value, to_value], RRCChannel.OUT_OF_BAND

    def _try_read_outgoing(self):
        raw = self.read_output()

        _magic, used_words = struct.unpack_from("<II", raw, 0)

        if used_words == 0:
            return None

        # This is a sanity check.
        # if this happens, something broke very terribly
        if used_words > 0x400:
            return b"", ShimStatus.SHIM_DEAD

        off = 2 * U32_LEN + self.outgoing_off
        end = 2 * U32_LEN + used_words * 4

        if off >= end:
            return None

        payload_len = struct.unpack_from(U32, raw, off)[0]
        off += U32_LEN

        pl = raw[off:off + payload_len]
        off += align4(payload_len)

        srb_id = struct.unpack_from(U32, raw, off)[0]
        off += U32_LEN

        src_layer = struct.unpack_from(U32, raw, off)[0]
        off += U32_LEN

        self.outgoing_off = off - (2 * U32_LEN)

        ch = self._out_layer_to_rrc_channel(src_layer, srb_id)

        logger.warning(
            f"[<-- Quectel raw] layer={src_layer} srb={srb_id} "
            f"len={payload_len} pl={pl.hex()}"
        )

        return pl, ch

    def _clear_outgoing(self):
        self._write_modem_mem_bytes(
            self.const["OUTGOING_MESSAGE_ADDR"],
            b"\x00\x00\x00\x00" * 0x100,
        )


    def _clear_states(self):
        self._write_modem_mem_bytes(
            self.const["STATE_VARIABLE_CHANGE_ADDR"],
            b"\x00\x00\x00\x00",
        )

    def _finish_iteration(self):
        self._clear_outgoing()
        self._clear_states()

        self.outgoing_off = 0
        self.state_off = 0

    def read_cov_map(self) -> bytes:
        cov_addr: int = self.const["COV_MAP_ADDR"]
        cov_size: int = self.const["COV_MAP_SIZE"]

        return self._read_modem_mem(cov_addr, cov_size)

    def reset_cov_map(self) -> None:
        cov_addr: int = self.const["COV_MAP_ADDR"]
        cov_size: int = self.const["COV_MAP_SIZE"]

        self._write_modem_mem_bytes(cov_addr, b"\x00" * cov_size)

    def read_cov_hdr(self) -> dict[str, int]:
        cov_hdr_addr: int = self.const["COV_HDR_ADDR"]

        raw = self._read_modem_mem(cov_hdr_addr, 7 * 4)

        hdr = {
            "magic": int.from_bytes(raw[0:4], "little"),
            "version": int.from_bytes(raw[4:8], "little"),
            "map_size": int.from_bytes(raw[8:12], "little"),
            "iter_count": int.from_bytes(raw[12:16], "little"),
            "is_ready": int.from_bytes(raw[16:20], "little"),
            "dump_ready": int.from_bytes(raw[20:24], "little"),
            "last_lr": int.from_bytes(raw[24:28], "little"),
        }

        logger.debug(
            "Coverage hdr: "
            + f"map_size={hdr['map_size']} "
            + f"iter_count={hdr['iter_count']} "
            + f"last_lr={hex(hdr['last_lr'])}"
        )

        return hdr



    def init_cov_map(self) -> None:
        """
        typedef struct __attribute__((packed)) {
          int magic;
          int version;
          int map_size;
          int iter_count;
          int is_ready;
          int dump_ready;
          int last_lr;
          char  reserved[64 - 7*4];
        } cov_hdr_t;
        """
        cov_hdr_addr: int = self.const["COV_HDR_ADDR"]
        cov_magic: int = self.const["COV_MAGIC"]
        cov_size: int = self.const["COV_MAP_SIZE"]

        hdr = (
            cov_magic.to_bytes(4, "little")
            + (1).to_bytes(4, "little")          # version
            + cov_size.to_bytes(4, "little")     # map_size
            + (0).to_bytes(4, "little")          # iter_count
            + (0x13371337).to_bytes(4, "little") # is_ready
        )

        self._write_modem_mem_bytes(cov_hdr_addr, hdr)

    # -------------------------------------------------------------------------
    # Commands for our init sc
    # -------------------------------------------------------------------------

    def _send_spipe_event(self, event_id: int):
        adb.shell(
            f'printf "\\x{event_id:02x}\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00" '
            f"> {self.spipe_dev}",
            sid=self.serial
        )

    def send_injected_rrc_msg(self):
        self._send_spipe_event(0x04)

    def send_unsol_phy_sync_result_ind(self):
        self._send_spipe_event(0x07)

    def send_unsol_basestation_gone(self):
        self._send_spipe_event(0x09)

    def send_unsol_tx_rrc_rel_pucch_srs_ind(self):
        self._send_spipe_event(0x10)

    def send_unsol_tx_rrc_ra_status_ind(self):
        self._send_spipe_event(0x12)

    def send_unsol_tx_rrc_rnti_modify_ind(self):
        self._send_spipe_event(0x16)

    # -------------------------------------------------------------------------
    # Channel stuff...
    # -------------------------------------------------------------------------

    def _rrc_channel_to_layer(self, ch: int) -> tuple[int, int, bool]:
        if ch == 1:
            return LAYER_DLSCH, 0, False

        if ch == 2:
            return LAYER_CCCH, 0, False

        if ch == 3:
            return LAYER_DCCH, 1, True

        return LAYER_DCCH, 1, True

   # TODO: need to make this!
    def _out_layer_to_rrc_channel(self, layer: int, srb_id: int):
       if layer == LAYER_CCCH or srb_id == 0:
           for name in ("UL_CCCH", "CCCH"):
               if hasattr(RRCChannel, name):
                   return getattr(RRCChannel, name)

       for name in ("UL_DCCH", "DCCH"):
           if hasattr(RRCChannel, name):
               return getattr(RRCChannel, name)

       # Last-resort fallback; your handler may reject this if it needs enum values.
       return layer

    # -------------------------------------------------------------------------
    # Output symbol simplification
    # -------------------------------------------------------------------------

    def _simplify_out(self, out_msg):
        new_out = []
        flows = defaultdict(list)

        for entry in out_msg:
            if isinstance(entry, list):
                flows[entry[0]].append((entry[1], entry[2]))
            else:
                new_out.append(entry)

        for key, vals in flows.items():
            first_start = vals[0][0]
            last_end = vals[-1][1]
            new_out.append(f"[{key}:{first_start}-{last_end}]")

        new_out.sort()

        if len(new_out) > 0:
            return " ++ ".join(new_out)

        return "ε"
