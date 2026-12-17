from yaml import safe_load
from typing import Optional, List, Dict, Union


class JmpTraceConfig:
    class UECrypto:
        def __init__(
            self, opc: str, ki: str, nas: Dict[str, Union[str, int, Dict[str, str]]]
        ):
            self.opc = opc
            self.ki = ki
            self.nas = nas

    class GUAMI:
        def __init__(self, amf_set_id: int, amf_pointer_id: int, amf_region_id: int):
            self.amf_set_id = amf_set_id
            self.amf_pointer_id = amf_pointer_id
            self.amf_region_id = amf_region_id

    class ME:
        def __init__(self, imei: str, imeisv: str, tmsi: int):
            self.imei = imei
            self.imeisv = imeisv
            self.tmsi = tmsi

    class USIM:
        def __init__(self, supi: str):
            self.supi = supi

    class Core:
        def __init__(self, mnc: str, mcc: str, tac: int, cell_id: str, req_rinmr: bool):
            self.mnc = mnc
            self.mcc = mcc
            self.tac = tac
            self.cell_id = cell_id
            self.req_rinmr = req_rinmr

    class Target:
        def __init__(self, binary: str, outofband: bool, shim_adapter: str, safe_mode: bool):
            self.binary = binary
            self.outofband = outofband
            self.shim_adapter = shim_adapter
            self.safe_mode = safe_mode

    class Message:
        def __init__(
            self,
            prot: str,
            type: str,
            nested: Optional[List["JmpTraceConfig.Message"]] = None,
        ):
            self.prot = prot
            self.type = type
            self.nested = nested or []

        def __repr__(self):
            return f"prot: {self.prot}, type: {self.type}, nested: {self.nested}"

        def from_str(s: str) -> "JmpTraceConfig.Message":
            # Parse the string (TYPE-PROT-TYPE-PROT-TYPE-PROT)
            split = s.split("-")
            if len(split) % 2 != 0:
                raise ValueError(f"Invalid message format: {s}")

            # Create the nested messages
            inner_nest = []
            if len(split) > 4:
                inner_nest = [JmpTraceConfig.Message(prot=split[4], type=split[5])]
            else:
                inner_nest = []

            nest = []
            if len(split) > 2:
                nest = [
                    JmpTraceConfig.Message(
                        prot=split[2], type=split[3], nested=inner_nest
                    )
                ]
            else:
                nest = []

            return JmpTraceConfig.Message(prot=split[0], type=split[1], nested=nest)

        def to_str(self) -> str:
            # Convert the message to a string
            msg_str = f"{self.prot}-{self.type}"
            curr_msg = self

            # Only take the first nested message (should be enough)
            if curr_msg.nested is not None and len(curr_msg.nested) > 0:
                for nest_msg in curr_msg.nested:
                    msg_str += "-"
                    msg_str += nest_msg.to_str()

            return msg_str

    class Action:
        def __init__(self, direction: str, messages: List["JmpTraceConfig.Message"]):
            self.direction = direction
            self.messages = messages

        def __repr__(self):
            return f"[{'--->' if self.direction == 'in' else '<---'}] messages: {self.messages}"

    def __init__(
        self,
        ue_crypto: "JmpTraceConfig.UECrypto",
        guami: "JmpTraceConfig.GUAMI",
        me: "JmpTraceConfig.ME",
        usim: "JmpTraceConfig.USIM",
        core: "JmpTraceConfig.Core",
        target: "JmpTraceConfig.Target",
        actions: List["JmpTraceConfig.Action"],
    ):
        self.ue_crypto = ue_crypto
        self.guami = guami
        self.me = me
        self.usim = usim
        self.core = core
        self.target = target
        self.actions = actions

    @staticmethod
    def from_file(path: str) -> "JmpTraceConfig":
        with open(path, "r") as f:
            return JmpTraceConfig.from_yaml(f.read())

        cfg = JmpTraceConfig.from_dict(data)
        f.close()

        return cfg

    @staticmethod
    def from_dict(data: dict) -> "JmpTraceConfig":
        ue_crypto = JmpTraceConfig.UECrypto(
            opc=data["config"]["ue_crypto"]["opc"],
            ki=data["config"]["ue_crypto"]["ki"],
            nas=data["config"]["ue_crypto"]["nas"],
        )

        guami = JmpTraceConfig.GUAMI(
            amf_set_id=data["config"]["guami"]["amf_set_id"],
            amf_pointer_id=data["config"]["guami"]["amf_pointer_id"],
            amf_region_id=data["config"]["guami"]["amf_region_id"],
        )

        me = JmpTraceConfig.ME(
            imei=data["config"]["me"]["imei"],
            imeisv=data["config"]["me"]["imeisv"],
            tmsi=data["config"]["me"]["tmsi"],
        )

        usim = JmpTraceConfig.USIM(supi=data["config"]["usim"]["supi"])

        core = JmpTraceConfig.Core(
            mnc=data["config"]["core"]["mnc"],
            mcc=data["config"]["core"]["mcc"],
            tac=data["config"]["core"]["tac"],
            cell_id=data["config"]["core"]["cell_id"],
            req_rinmr=data["config"]["core"]["req_rinmr"],
        )

        target = JmpTraceConfig.Target(
            binary=data["target"]["binary"],
            outofband=data["target"]["outofband"],
            shim_adapter=data["target"]["shim_adapter"],
            safe_mode=data["target"]["safe_mode"],
        )

        actions = []
        for action in data["actions"]:
            direction = "out" if "out" in action else "in"
            messages_data = action[direction]

            messages = []
            for msg_data in messages_data:

                def parse_message(msg):
                    # if prot = *, then we have a wildcard
                    if msg["prot"] == "*":
                        return JmpTraceConfig.Message(prot="*", type="*")

                    return JmpTraceConfig.Message(
                        prot=msg["prot"],
                        type=msg["type"],
                        nested=[parse_message(n["msg"]) for n in msg.get("nested", [])],
                    )

                messages.append(parse_message(msg_data["msg"]))

            actions.append(
                JmpTraceConfig.Action(direction=direction, messages=messages)
            )

        return JmpTraceConfig(ue_crypto, guami, me, usim, core, target, actions)

    @staticmethod
    def from_yaml(yaml_str: str) -> "JmpTraceConfig":
        data = safe_load(yaml_str)
        return JmpTraceConfig.from_dict(data)


if __name__ == "__main__":
    # Example usage
    TRACE_PATH = "./data/traces/ueransim.yaml"

    # Load the YAML file
    with open(TRACE_PATH, "r") as f:
        yaml_content = f.read()

    config = JmpTraceConfig.from_yaml(yaml_content)
    print(config)
