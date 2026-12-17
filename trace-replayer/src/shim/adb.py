import subprocess
import threading
import time
import os
from pathlib import Path
from typing import List, Optional, Dict

def adb(args: List[str], background=False, timeout=None, retries=0, silent=True, check_code=True, sid=None) -> str:

    full_args = ["adb"]

    if sid is not None:
        full_args += ["-s", str(sid)]

    # append all args
    full_args += list(args)

    if not silent:
        print(full_args, sid)

    if background:
        subprocess.Popen(full_args)
        return ""

    try:
        result = subprocess.run(
            full_args, capture_output=True, text=True, timeout=timeout
        )

        if check_code:
            result.check_returncode()

        return result.stdout
    except TimeoutError as e:
        raise e

def get_serial_ids(silent=True) -> List[str]:
    """
    Returns mapping:
        usb port -> adb serial

    Example:
        {"usb:4-1": "0123456789ABCDEF"}
    """
    out = adb(["devices", "-l"], silent=silent, retries=3, sid=None)
    devices = []

    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[1] != "device":
            continue

        usb_port = next((p for p in parts if p.startswith("usb:")), None)

        if usb_port is not None:
            devices.append(usb_port)

    return devices


def push(src: Path, target: Path, silent = True, sid = None):
    try:
        adb(["push", str(src), str(target)], silent=silent, retries=3, sid=sid)
    except subprocess.CalledProcessError as e:
        print("error", e.output, e.stderr)
        raise e

def pull(src: Path, target: Path, move_root_file=True, sid=None):
    try:
        adb(["pull", str(src), str(target)], sid=sid)
    except subprocess.CalledProcessError as e:
        raise e

def shell(*args: str, user="root", background=False, silent=True, check_code=False, timeout=60, sid=None) -> str:
    return adb(
        ["shell"] + list(args), background=background, silent=silent, check_code=check_code, timeout=timeout, sid=sid
    )

