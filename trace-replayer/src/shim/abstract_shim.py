import abc
from typing import List, Tuple

class AbstractShim(abc.ABC):
    @abc.abstractmethod
    def start(self) -> bool:
        pass

    @abc.abstractmethod
    def stop(self):
        pass

    @abc.abstractmethod
    def send_msg(self, rrc_pl: bytes, rrc_msg_type: int) -> bool:
        pass

    @abc.abstractmethod
    def recv_msg(self, ue) -> Tuple[str, List[bytes]]:
        pass

class ShimStatus(object):
    OK = 0
    NONE = -1
    TX_DONE = -2
    SHIM_DEAD = -3
