import sys
sys.path.insert(0, "../src")
from NR.RRC.generator import *
from context.nrue import *

# Create ctx with config
cfg = JmpTraceConfig.from_file("./data/traces/ueransim.yaml")
ctx = NRContext.from_config(cfg)

# Generate all rrc messages

print("# ===== BCCH-BCH =====")
print(f"rrc_mib = {gen_rrc_mib(ctx)}")

print("# ===== DL-CCCH =====")
print(f"rrc_setup = {gen_rrc_setup(ctx)}")
print(f"rrc_rejec = {gen_rrc_reject(ctx)}")

print("# ===== DL-SCH =====")
print(f"rrc_sib1 = {gen_rrc_sib1(ctx)}")
print(f"rrc_system_information = {gen_rrc_system_information(ctx)}")

print("# ===== DL-DCCH =====")
print(f"rrc_reconfiguration = {gen_rrc_reconfiguration(ctx)}")
print(f"rrc_resume = {gen_rrc_resume(ctx)}")
print(f"rrc_release = {gen_rrc_release(ctx)}")
print(f"rrc_reestablishment = {gen_rrc_reestablishment(ctx)}")
print(f"rrc_securitymodecommand = {gen_rrc_securitymodecommand(ctx)}")
print(f"rrc_dlInformationTransfer = {gen_rrc_dlInformationTransfer(ctx, b'')}")
print(f"rrc_ueCapabilityReq = {gen_rrc_ueCapabilityReq(ctx)}")
print(f"rrc_counterCheck = {gen_rrc_counterCheck(ctx)}")


print("# ===== PCCH =====")
print(f"rrc_paging = {gen_rrc_paging(ctx)}")
