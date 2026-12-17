"""
Adapter to setup, teardown a Software Baseband instance and to send and receive messages (RRC PDUs) to/from it.
"""

from queue import Empty, SimpleQueue
from random import randint
import socket
import subprocess
import threading
import time
import os
import signal
from typing import List, Tuple
from collections import defaultdict

from shim.bip_dissector import BIP, BIPPDUTransmission
from config.log_cfg import logger
from NR.RRC.handler import handle_ul_rrc as nr_ul_rrc
from LTE.RRC.handler import handle_ul_rrc as lte_ul_rrc
from NR.RRC.generator import RRCChannel
from shim.abstract_shim import ShimStatus, AbstractShim
from context.ue import Context
from context.nrue import NRContext


class SoftwareBaseBand(AbstractShim):
    ue_ip_address: str
    ue_port: int
    ue_bin_path: str
    ue_tmp_id: int  # BIP specifics
    ue_next_exp_cnt: int  # BIP specifics
    invalid: bool  # If this is set, the run is invalid

    ue_proc_handle: object
    debug_external: bool  # If we run the UE in gdb outside of the shim

    # We have to run a UDP server to mimic the Software Baseband gNB
    srv_ip_address: str
    srv_port: int

    # UDP server things
    server_socket: object
    server_thread: object
    stdout_mon: object
    running: bool

    # Copy for debug
    trace: List[str]
    died: bool
    sent_last_msg: bool

    # Sync read queue
    recv_queue: SimpleQueue

    def __init__(
        self,
        bin_path: str,
        srv_ip_address: str = "0.0.0.0",
        debug_external: bool = False,
        trace: List[str] = None,
    ):
        # Given string for UE path
        self.ue_bin_path = bin_path

        # We have to get this from the first packet
        self.ue_ip_address = None
        self.ue_port = None

        if not debug_external:
            self.ue_tmp_id = randint(0, 0xFFFFFFFF)
        else:
            self.ue_tmp_id = 0x01

        self.ue_next_exp_cnt = 0
        self.invalid = False

        # Debugging
        self.debug_external = debug_external

        self.ue_proc_handle = None

        self.srv_ip_address = srv_ip_address

        # Thread and socket
        self.server_socket = None
        self.server_thread = None
        self.stdout_mon = None
        self.running = False

        # Debug if crashed
        self.trace = trace
        self.died = False
        self.sent_last_msg = False

        # Queue for received packets
        self.recv_queue = SimpleQueue()
        self.buf = b""

    def start(self):
        # Start a new thread with the UDP server
        remaining_tries = 5
        while remaining_tries > 0:
            try:
                self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                if not self.debug_external:
                    self.server_socket.bind((self.srv_ip_address, 0))
                else:
                    # Use the wireshark dissector thing
                    self.server_socket.bind((self.srv_ip_address, 6897))

                _, port = self.server_socket.getsockname()  # Get assigned port
                self.srv_port = port

                self.server_socket.setblocking(False)
                try:
                    self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1<<20)  # 1 MiB
                except OSError:
                    pass

                # We made it past the creation, go on
                break
            except Exception as e:
                logger.error(
                    f"Error starting server socket: {e} (tries left: {remaining_tries})"
                )
                remaining_tries -= 1
                time.sleep(0.1)
                if remaining_tries == 0:
                    return False

        # Start the server (flag)
        self.running = True

        self.server_thread = threading.Thread(
            target=self._udp_server_handler, daemon=True
        )
        self.server_thread.start()

        # Start Software Baseband (With script)
        if not self.debug_external:
            # Check if file exists
            if not os.path.exists(self.ue_bin_path):
                raise ValueError(
                    f"ERROR: Software Baseband not found: {self.ue_bin_path}"
                )

            try:
                # Start the process
                self.ue_proc_handle = subprocess.Popen(
                    [f"{self.ue_bin_path} {self.srv_port} {self.ue_tmp_id}"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    shell=True,
                    preexec_fn=os.setsid,  # Create a new process group
                )

                # Print output line by line
                def catch_queue(proc):
                    import selectors

                    sel = selectors.DefaultSelector()
                    sel.register(proc.stdout, selectors.EVENT_READ)

                    # Check if the process is still running
                    while self.running:
                        # Check live status (crash)
                        if proc.poll() is not None:
                            exit_code = proc.returncode
                            self.died = exit_code != 0

                            # Print exceptional exits
                            if self.died:
                                logger.error(
                                    f"Software Baseband process stopped with exit code: {exit_code} (continuing..)"
                                )
                                logger.error(self.buf.decode())
                                logger.error(f"Trace: {self.trace}")

                            break

                        events = sel.select(timeout=0.01)
                        for key, _ in events:
                            line = key.fileobj.read1(1024)
                            self.buf += line

                        # Stop right here
                        if not self.running:
                            break

                # Start a thread to catch stdout
                self.stdout_mon = threading.Thread(
                    target=catch_queue, args=(self.ue_proc_handle,), daemon=True
                )
                self.stdout_mon.start()

                # Wait for a short time to allow the process to initialize
                logger.debug("Software Baseband started.")
            except Exception as e:
                logger.error(f"ERROR: Failed to start Software Baseband: {e}")
        else:
            logger.debug("Software Baseband started in external debugger mode.")
            logger.debug("Make sure to start the process manually!")

        # Wait for a bit until Software Baseband sends the first packet
        while (not self.ue_ip_address) and self.running:
            logger.debug("Waiting for Software Baseband to send the first packet...")
            # Just a busy loop
            time.sleep(0.1)

        return self.running

    def stop(self):
        self.running = False

        if self.server_socket:
            try:
                self.server_socket.close()  # Close the socket
                logger.debug("Server socket closed.")
            except Exception as e:
                logger.error(f"Error closing server socket: {e}")

        # Join the stdout monitor thread
        if self.stdout_mon and self.stdout_mon.is_alive():
            self.stdout_mon.join()
            logger.debug("STDOUT monitor joined.")

        # Join the server thread
        if self.server_thread and self.server_thread.is_alive():
            self.server_thread.join()
            logger.debug("Server stopped.")

        # Stop Software Baseband process, if it did not yet stop itself
        if self.ue_proc_handle is not None and self.ue_proc_handle.poll() is None:
            os.kill(self.ue_proc_handle.pid, signal.SIGKILL)
            os.killpg(os.getpgid(self.ue_proc_handle.pid), signal.SIGKILL)
            try:
                self.ue_proc_handle.wait()
            except subprocess.TimeoutExpired:
                logger.error("Failed to terminate Software Baseband process in time.")

    def send(
        self, rrc_pl: bytes, rrc_msg_type: int, last_msg: bool, is_nr: bool = True
    ):
        rrc_len = len(rrc_pl)
        self.sent_last_msg = last_msg

        # Create the BIP packet
        packet = (
            BIP(
                start=0x09,
                version_major=3,
                version_minor=2,
                version_patch=1 if last_msg else 0,
                msg_type=6,  # PDU Transmission
                instance=0x00000001,
                msg_counter=0x00000000,
            )
            / (
                BIPPDUTransmission(
                    pdu_type=1,
                    pdu_id=0,
                    nr_rrc_msg_type=rrc_msg_type,
                    pdu_length=rrc_len,
                )
                if is_nr
                else BIPPDUTransmission(
                    pdu_type=0,
                    pdu_id=0,
                    lte_rrc_msg_type=rrc_msg_type,
                    pdu_length=rrc_len,
                )
            )
            / rrc_pl
        )

        # Encode the packet
        packet_bytes = packet.build()

        if self.server_socket and self.ue_ip_address and self.ue_port and self.running:
            self.server_socket.sendto(packet_bytes, (self.ue_ip_address, self.ue_port))
            return True

        return False

    # Be consistent with recv_msg
    send_msg = send

    def _udp_server_handler(self):
        logger.debug(f"UDP Server: {self.srv_ip_address}:{self.srv_port}")
        BUF_SZ = 65535
        rx_buf = bytearray(BUF_SZ)
        view = memoryview(rx_buf)

        while self.running:
            try:
                nbytes, client_addr = self.server_socket.recvfrom_into(view, BUF_SZ)

                # If the client addr is not set, set it
                if not self.ue_ip_address:
                    self.ue_ip_address = client_addr[0]
                    self.ue_port = client_addr[1]
                    # First heartbeat - skip
                    # logger.debug("Skipping first heartbeat...")

                # Enqueue raw datagram slice; no parsing in RX thread
                pkt = bytes(view[:nbytes])  # copy out; or use a small buffer pool
                self.recv_queue.put(pkt)

            except OSError as e:
                if not self.running:
                    break
            except BlockingIOError as e:
                if not self.running:
                    break
            except Exception as e:
                logger.error(f"Exception in server handler: {e}")

    # Interface: bytes, ch
    def recv(self, timeout: float = 0.05) -> BIP:

        # Short circuit dead shims!
        if self.died:
            return b"", ShimStatus.SHIM_DEAD

        try:
            item = self.recv_queue.get(block=True, timeout=timeout)
        except Empty:
            return b"", ShimStatus.NONE

        # Otherwise item is a raw datagram
        data = item
        try:
            bip_p = BIP(data)
        except Exception as e:
            logger.info(f"Failed to parse: {e}")
            return b"", ShimStatus.SHIM_DEAD

        if not bip_p:
            return b"", ShimStatus.SHIM_DEAD

        # Get the counter values [needs to start w/ 0]
        ue_tmp_id: int = bip_p.instance
        msg_counter: int = bip_p.msg_counter
        if ue_tmp_id != self.ue_tmp_id:
            raise ValueError(f"ID {self.ue_tmp_id} != {ue_tmp_id}")
        if msg_counter != self.ue_next_exp_cnt:
            raise ValueError(f"CNT {self.ue_next_exp_cnt} != {msg_counter}")
        self.ue_next_exp_cnt += 1

        # We just received the first packet, so we are done here.
        # This is to get the socket information of the UE.
        if self.ue_next_exp_cnt == 1:
            return b"", ShimStatus.NONE

        # Heartbeats and OOB
        if bip_p.haslayer("BIPOutOfBandNotification"):
            oob = bip_p["BIPOutOfBandNotification"]
            if oob.target_addr == 0:
                return b"", ShimStatus.TX_DONE
            else:
                return ([oob.target_addr, oob.from_value, oob.to_value],
                        RRCChannel.OUT_OF_BAND)

        if not bip_p.haslayer("BIPPDUTransmission") or bip_p.pdu_type not in (0, 1):
            return b"", ShimStatus.NONE

        # We got our payload. Now give it on
        pdu_transmission = bip_p["BIPPDUTransmission"]
        ch = (pdu_transmission.lte_rrc_msg_type if bip_p.pdu_type == 0
              else pdu_transmission.nr_rrc_msg_type)
        pl = bytes(pdu_transmission.payload)

        return pl, ch

    def recv_msg(self, ue: Context) -> Tuple[str, List[bytes]]:
        # By default we are "EPSILON"
        out_msg = []

        # Resulting bytes
        res_bytes = []

        while True:
            # We expect at least a "heartbeat"
            pl, status = self.recv(0.01)

            # Actual payload
            if status >= ShimStatus.OK:
                # Status contains the channel
                ch = status

                # Process it, if it is a message from an actual channel
                if ch < RRCChannel.OUT_OF_BAND:
                    msg_type_s, rrc_msg, nas_msg = (
                        nr_ul_rrc(ue, pl, ch)
                        if isinstance(ue, NRContext)
                        else lte_ul_rrc(ue, pl, ch)
                    )
                    # Get tye type and append it
                    out_msg.append(msg_type_s)
                    res_bytes.append((msg_type_s, rrc_msg, nas_msg))
                    logger.debug(f"[<--] {out_msg}")
                # Otherwise it is an out-of-band message [STATE: FROM -> TO]
                else:
                    msg_type_s = pl

                    # We might only want to collect
                    # if we really consider this information vector.
                    if ue.collect_out_of_band:
                        out_msg.append(msg_type_s)

                        # Put the message into the buffer for further processing
                        res_bytes.append(("[S]", None, None))
                        logger.debug(f"[<--] {out_msg}")

            # Heartbeat message boundary, transaction done
            if status == ShimStatus.TX_DONE:
                # logger.debug(f"Transaction complete (received {len(out_msg)} messages)")
                break

            # Shim died - crash is terminal! Discard pre-crash fragments
            if status == ShimStatus.SHIM_DEAD:
                out_msg = ["🪦"]
                res_bytes.clear()
                break

            # We die due to inconsistency
            if not self.running:
                raise ValueError("Unexpected shim death")

        # Compute final output
        new_out = []

        # To simplify state transitions
        flows = defaultdict(list)

        # Simplify and sort
        for entry in out_msg:
            if isinstance(entry, List):
                flows[entry[0]].append((entry[1], entry[2]))
            else:
                new_out.append(entry)

        # Now make one entry per state flow
        simplified_flows = []
        for key, vals in flows.items():
            first_start = vals[0][0]
            last_end = vals[-1][1]
            simplified_flows.append(f"[{key}:{first_start}-{last_end}]")

        new_out.extend(simplified_flows)

        # Make sure that is is lexicographic for our symbols
        new_out.sort()

        # Join them to one string ++ separated
        if len(new_out) > 0:
            new_out = " ++ ".join(new_out)
        else:
            new_out = "ε"

        return (new_out, res_bytes)
