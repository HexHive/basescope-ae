--[[
--
-- BaseJMP introspection Protocol (bip) for BaseJMP
--
-- Dissector for LTE/5G messages and State Variables for re-hosted and emulated basebands
-- Out of band notifications are for example to indicate state changes in the baseband
--
--]]

local bip = Proto("bip", "BaseJMP Introspection Protocol")
local fields = bip.fields

local msgTypeNames = {
    [0] = "[Reserved]",
    [1] = "[Reserved]",
    [2] = "[Reserved]",
    [3] = "[Reserved]",
    [4] = "Out-of-band Notification", -- Get state changes
    [5] = "Out-of-band Modification", -- Perform state changes
    [6] = "PDU Transmission",
    [7] = "PDU Transmission ACK",
}

local pduTypeNames = {
    [0] = "LTE_RRC",
    [1] = "NR_RRC",
    [2] = "Data"
}

local lteRrcMsgTypeNames = {
    [0] = "BCCH-BCH",
    [1] = "BCCH-DL-SCH",
    [2] = "MCCH",
    [3] = "PCCH",
    [4] = "DL_CCCH",
    [5] = "DL-DCCH",
    [6] = "UL_CCCH",
    [7] = "UL_DCCH",
}

local nrRrcMsgTypeNames = {
    [0] = "BCCH-BCH",
    [1] = "BCCH-DL-SCH",
    [2] = "DL-CCCH",
    [3] = "DL-DCCH",
    [4] = "PCCH",
    [5] = "UL-CCCH",
    [6] = "UL-CCCH1",
    [7] = "UL-DCCH",
}

local lteRrcDissectors = {
    [0] = "lte-rrc.bcch.bch",
    [1] = "lte-rrc.bcch.dl.sch",
    [2] = "lte-rrc.mcch",
    [3] = "lte-rrc.pcch",
    [4] = "lte-rrc.dl.ccch",
    [5] = "lte-rrc.dl.dcch",
    [6] = "lte-rrc.ul.ccch",
    [7] = "lte-rrc.ul.dcch",
}

local nrRrcDissectors = {
    [0] = "nr-rrc.bcch.bch",
    [1] = "nr-rrc.bcch.dl.sch",
    [2] = "nr-rrc.dl.ccch",
    [3] = "nr-rrc.dl.dcch",
    [4] = "nr-rrc.pcch",
    [5] = "nr-rrc.ul.ccch",
    [6] = "nr-rrc.ul.ccch1",
    [7] = "nr-rrc.ul.dcch",
}

fields.Version = ProtoField.string("bip.version", "Version")
fields.MsgType = ProtoField.uint8("bip.message_type", "Message Type", base.DEC, msgTypeNames)

fields.Instance = ProtoField.uint32("bip.instance", "Instance ID", base.DEC)
fields.MsgCounter = ProtoField.uint32("bip.msg_counter", "Monotonic message Counter", base.DEC)

fields.PduType = ProtoField.uint8("bip.pdu_type", "PDU Type", base.DEC, pduTypeNames)
fields.PduId = ProtoField.uint32("bip.pdu_id", "PDU ID", base.DEC)
fields.NRrrcMsgType = ProtoField.uint32("bip.rrc_message_type", "RRC Message Type", base.DEC, nrRrcMsgTypeNames)
fields.LTErrcMsgType = ProtoField.uint32("bip.rrc_message_type", "RRC Message Type", base.DEC, lteRrcMsgTypeNames)
fields.PduLength = ProtoField.uint32("bip.pdu_length", "PDU Length", base.DEC)
fields.PduSessionId = ProtoField.uint32("bip.pdu_session_id", "PDU Session ID", base.DEC)
fields.AcknowledgeItem = ProtoField.uint32("bip.ack_item", "PDU ID")

fields.TargetAddr = ProtoField.uint32("bip.target_addr", "Target Address", base.DEC)
fields.FromValue = ProtoField.uint32("bip.from_value", "From Value", base.DEC)
fields.ToValue = ProtoField.uint32("bip.to_value", "To Value", base.DEC)

function bip.dissector(buffer, pinfo, tree)
    if buffer:len() == 0 then return end
    if buffer(0, 1):uint() ~= 0x09 then return end

    pinfo.cols.protocol = bip.name

    local versionNumber = buffer(1, 1):uint() .. "." .. buffer(2, 1):uint() .. "." .. buffer(3, 1):uint()
    local subtree = tree:add(bip, buffer(), "LTE & 5G Radio Link Inspection Protocol")

    subtree:add(fields.Version, buffer(1, 3), versionNumber)
    subtree:add(fields.MsgType, buffer(4, 1))
    local msgType = buffer(4, 1):uint()

    pinfo.cols.info = msgTypeNames[msgType]
    subtree:add(fields.Instance, buffer(5, 4))
    subtree:add(fields.MsgCounter, buffer(9, 4))

    if msgType == 4 then -- Out-Of-Band Notification
        subtree:add(fields.TargetAddr, buffer(13,4))
        subtree:add(fields.FromValue, buffer(17,4))
        subtree:add(fields.ToValue, buffer(21,4))

    elseif msgType == 5 then -- Out-Of-Band Modification
        subtree:add(fields.TargetAddr, buffer(13,4))
        subtree:add(fields.FromValue, buffer(17,4))
        subtree:add(fields.ToValue, buffer(21,4))

    elseif msgType == 6 then -- PDU Transmission [Containing LTE RRC, NR RRC or Data PDU]
        local pduType = buffer(13, 1):uint()
        subtree:add(fields.PduType, buffer(13, 1))
        subtree:add(fields.PduId, buffer(14, 4))

        if pduType == 0 then -- LTE RRC PDU
            local rrcMsgType = buffer(18, 4):uint()
            local pduLength = buffer(22, 4):uint()
            subtree:add(fields.LTErrcMsgType, buffer(18, 4))
            subtree:add(fields.PduLength, buffer(22, 4))
            Dissector.get(lteRrcDissectors[rrcMsgType]):call(buffer(26, pduLength):tvb(), pinfo, tree)

        elseif pduType == 1 then -- NR RRC PDU
            local rrcMsgType = buffer(18, 4):uint()
            local pduLength = buffer(22, 4):uint()
            subtree:add(fields.NRrrcMsgType, buffer(18, 4))
            subtree:add(fields.PduLength, buffer(22, 4))
            Dissector.get(nrRrcDissectors[rrcMsgType]):call(buffer(26, pduLength):tvb(), pinfo, tree)

        elseif (pduType == 2) then -- Data PDU (arbitrary data)
            subtree:add(fields.PduSessionId, buffer(18, 4))
            local pduLength = buffer(22, 4):uint()
            subtree:add(fields.PduLength, buffer(22, 4))
            Dissector.get("ip"):call(buffer(26, pduLength):tvb(), pinfo, tree)
        end

    elseif msgType == 7 then -- PDU Transmission ACK
        local ackCount = buffer(13, 4):uint()
        local ackArray = subtree:add(bip, buffer(13, 4), "Acknowledge List (" .. ackCount .. ")")
        for i = 1,ackCount,1 do
            ackArray:add(fields.AcknowledgeItem, buffer(17 + (i - 1) * 4, 4))
        end
    end
end

local udp_port = DissectorTable.get("udp.port")
udp_port:add(6897, bip)