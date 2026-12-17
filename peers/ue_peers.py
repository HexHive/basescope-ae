

import os
import sys

def start(rundir):

    try:
        os.makedirs(rundir, exist_ok=True)
        logf = open(os.path.join(rundir, "ue_peers.out"), "a", buffering=1)
        sys.stdout = logf
        sys.stderr = logf
    except OSError:
        pass

    print("ue_peers.start: rundir=%r pid=%d" % (rundir, os.getpid()))

    import ue_drive
    ue_drive.run(rundir)
