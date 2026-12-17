import copy
import random
from pycrate_asn1dir.RRCNR import NR_RRC_Definitions
from pycrate_asn1rt.utils import (
    TYPE_SEQ,
    TYPE_CHOICE,
    TYPE_SEQ_OF,
    TYPE_ENUM,
    TYPE_INT,
    TYPE_BIT_STR,
    TYPE_OCT_STR,
    TYPE_NULL,
    TYPE_BOOL,
)
from pycrate_asn1rt.asnobj_basic import INT

# ASN.1 Types that the RRC NR standard uses:
# - SEQUENCE
# - SEQUENCE OF
# - CHOICE
# - BIT STRING
# - ENUMERATED
# - INTEGER
# - OCTET STRING
# - BOOLEAN
# - NULL
# (Total: 9 types, e.g. REAL, UTF8String, etc. are not used)
# Actually RRC does not use all asn1 types :)

# ASN1 Sets have two types of constraints:
# - Root set constraints: [1,2,3] --> Only those are allowed
# - Root range constraints: 5..10 --> Only those are allowed
# - Extensible set/sequence: ... --> More elements can be added in the future
# ```
#   MySeq ::= ENUMERATED {
#    a(0),
#    b(1),
#    ...
# }`
# ```
# We actually dont find any example, where changes have been applied, so we
# only acount for the first two cases.

# ===== BCCH-BCH =====
rrc_mib = b"\x00\x00\x04"

BCH_MSG = {"mib": rrc_mib}


# ===== DL-CCCH =====
rrc_setup = b"(\x00\x08\x00\x00"
rrc_reject = b"\x08\x00"

DL_CCCH_MSG = {"setup": rrc_setup, "reject": rrc_reject}


# ===== DL-SCH =====
# rrc_sib1 = b'D\xa0\x08 \x02\x01\x00\x00\x01\x00\x00\x00\x00\n\x01\x0e\x00 \x00$d\xc0\x00&\xb0\x00?\x00\x04\x00\x00\x00I$!\xf0P\x80\x00\x00\x90\x00\x00\x91\x93\x80\x00L\x00\x02\x00E\x99\x88\x80\x01Zf\x81\xc0\x08R\xda\x00\xa0'
rrc_sib1 = b"\x7f\xff\x80\x00\x00M\x9c\x00  \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00@\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xb1\xc0\x03\x03\x84\x00\x00\t\x00\t\x19\x00\x00\x00\x1c\x00\x04\xdf\xe0\x00\x00\x00\x00\x00\x00\x00\x00\x1f\xc0\x01\x00\x00\x00\x12I\t|\x00\x00\x00\x00\x00(\xc0\x00\x00\x04$\x00\x0f\x10\x00\x00\x00\x01\x00\t\x19\x00\x00\x00\x00x\x00\t\xb7\x80@\x08\xb31\x00\x00\x80\x00\x00\x00\xbc\x00\t\x9a\xe0\x00\x00\x1c\x80\x00 \x00\x00\x00\x00)m\x00P\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x80"

rrc_system_information = b"\x00\x10\xff\xff\xff\xff\xaa\xaa"

DL_SCH_MSG = {
    # 'sib1': rrc_sib1,
    "system_information": rrc_system_information
}

# ===== DL-DCCH =====
rrc_reconfiguration = b"\x04\x80\x00"
rrc_resume = b"\x0e\x81\x02\x89\xc7\x80"
rrc_release = b"\x10 \x7f\xff\xff\xff\xff\xff\xff\xff\x80"
rrc_reestablishment = b"\x1a\x00"
rrc_securitymodecommand = b"$\x08\x00"
rrc_dlInformationTransfer = b".\x80\x00"
rrc_ueCapabilityReq = b"0\x08@"
rrc_counterCheck = b":\x00\x00\x00\x00\x18\x00\x00\x0c"

DL_DCCH_MSG = {
    "reconfiguration": rrc_reconfiguration,
    # 'resume': rrc_resume,
    # 'release': rrc_release,
    # 'reestablishment': rrc_reestablishment,
    # 'securitymodecommand': rrc_securitymodecommand,
    # # Do not handle this in fuzzing, we only change the payload (NAS)
    # # 'dlInformationTransfer': rrc_dlInformationTransfer,
    # 'ueCapabilityReq': rrc_ueCapabilityReq,
    # 'counterCheck': rrc_counterCheck
}

# ===== PCCH =====
# rrc_paging = b' \x00\x00\x00\x00\x10\xda@'
rrc_paging = b"?\xd0\x00\x00\x00\x10\xdaA\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x007\xff\xff\xff\xff\xfe\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
# rrc_paging = b"@"
# rrc_paging = b'\x80'

PCCH_MSG = {"paging": rrc_paging}

# Adding any of those turns the message unusable or does not do any reasonable mutation
DENY_LIST_CHOICE = ["messageClassExtension", "spare", "criticalExtensionsFuture"]


def mutate_add(msg_type, payload):
    # 1. Parse the payload (deserialize)
    msg_type.from_uper(payload)

    # Get a set of fields that can be added to the message
    # this is a list of tuples (path, field_def)
    _add_cands = _find_addable_fields(msg_type, [])

    # Filter out all candidates that add denylist elements
    add_cands = [
        (p, e)
        for (p, e) in _add_cands
        if not any(str(p[-1]).startswith(denied) for denied in DENY_LIST_CHOICE)
    ]
    # (`add_cands = _add_cands` used to sit here and threw the filter away, so DENY_LIST_CHOICE
    # was inert.  Measured impact on the QUECTEL corpus: 0 of 493 addable candidates are on the
    # list, so this changes nothing here -- it is restored because a filter that silently does
    # not apply is worse than no filter, and other targets' alphabets may well hit it.)
    # print(f"[!] Addable candidates: {add_cands}")

    # 2. Pick a field to add **randomly**
    # (for now, we iterate over all fields,
    #  since we want to explore whether all
    #  things work correctly.)
    while len(add_cands) > 0:
        ind, (path, field_def) = random.choice(list(enumerate(add_cands)))
        # print(f"applying modification {ind} at path {path} with field {field_def}")

        # a. Generate valid subtree for the new field
        new_val = _generate_valid_subtree(field_def)

        # b. retrieve the element that should contain
        # the new field (i.e. the parent)
        try:
            current_parent = msg_type.get_val_at(path[:-1])
            # print(f"Parent element: {current_parent}")

            # c. Add the new field to the parent
            # Three cases are possible:
            #   - The parent is a dict (sequence)
            #   - The parent is a list (sequence of)
            #   - The parent is a tuple (choice)

            # c.1. The parent is a dict (sequence)
            if isinstance(current_parent, dict):
                # c.1.1. Add the new field to the sequence,
                # by adding the new key to the dict, with the
                # corresponding value.

                # raise if the field is already set
                if current_parent.get(path[-1]) is not None:
                    raise ValueError(
                        f"Field {path[-1]} is already set: {current_parent[path[-1]]}, trying to set {new_val.get_val()}"
                    )

                current_parent[path[-1]] = new_val.get_val()
                msg_type.set_val_at(path[:-1], current_parent)

            # c.2. The parent is a list (sequence of)
            elif isinstance(current_parent, list):
                # Two cases are possible:
                # - Either the index is out of bounds (exactly the length of the list)
                # - The index is within bounds (replace the value at the index)

                # c.2.1. Index is out of bounds
                if len(current_parent) == path[-1]:
                    # Replace the value at the index
                    current_parent.append(new_val.get_val())
                elif path[-1] < len(current_parent):
                    # c.2.2. Index is within bounds
                    current_parent[path[-1]] = new_val.get_val()
                else:
                    # This should not happen, since we can only add at most once
                    # negative indices should not be possible
                    raise ValueError(
                        f"Index out of bounds {path[-1]} but list has length {len(current_parent)}"
                    )

                # Apply the mutation
                msg_type.set_val_at(path[:-1], current_parent)

            # c.3. The parent is a tuple (choice)
            elif isinstance(current_parent, tuple):
                # This is a choice which should be coresponding
                # to the actual contents of the choice
                if current_parent[0] != path[-1]:
                    raise ValueError(
                        f"Choice {current_parent[0]} does not match {path[-1]}"
                    )

                # raise if the choice is already set
                if current_parent[1] is not None:
                    raise ValueError(
                        f"Choice {path[-1]} is already set: {current_parent[1]}"
                    )

                # Replace the value in the tuple
                new_parent = (current_parent[0], new_val.get_val())
                msg_type.set_val_at(path[:-1], new_parent)

        except:
            continue

        # Done
        break

    # Serialize the message
    new_msg = msg_type.to_uper()

    return new_msg


# Generate minimal valid instance for a field definition
def _generate_valid_subtree(field_def, mut=False, top_lvl=False):
    # Key point: make it non-transparent, otherwise pycreate will complain
    field_def.set_trans(False)

    if field_def.TYPE == TYPE_SEQ:

        # Include all mandatory components
        if field_def._root_mand:
            # pycrate does only allow to set the whole dict
            # so we need to create a new dict with the mandatory
            inst_dict = {}
            for mand in field_def._root_mand:
                sub_instance = _generate_valid_subtree(field_def._cont[mand], mut=mut)
                inst_dict[mand] = sub_instance.get_val()

            field_def.set_val(inst_dict)

        # However, we might have only optional fields
        # Then pick exactly one of them, to satisfy the constraints
        else:
            if field_def._root_opt:
                # print(f"OPT: {field_def._root_opt}, {len(field_def._root_opt)}")
                rand_opt = random.randint(0, len(field_def._root_opt) - 1)
                selected_opt = field_def._root_opt[rand_opt]
                sub_instance = _generate_valid_subtree(
                    field_def._cont[selected_opt], mut=mut
                )
                field_def.set_val({selected_opt: sub_instance.get_val()})

            # It is an empty sequence
            else:
                field_def.set_val({})

    # The choice is already set by the exploration, so we pick it
    elif field_def.TYPE == TYPE_CHOICE:
        alt_name, alt_def = None, None
        # If we mutate, but not the top_level, we must stick to our choice
        if mut and not top_lvl and field_def._val:
            # Current choice
            alt_name, alt_def = (
                field_def._val[0],
                field_def._cont._dict[field_def._val[0]],
            )

        # If we are on the top_lvl we are allowed to switch (important!)
        # so we force it
        elif mut and top_lvl:
            opts = [
                (n, d)
                for (n, d) in (field_def._cont._dict.items())
                if n != field_def._val[0]
                or any(str(n).startswith(denied) for denied in DENY_LIST_CHOICE)
            ]
            alt_name, alt_def = random.choice(opts)

        # If we are generating something new, then noone cares about our choice
        # as we do not depend on previous settings
        else:
            opts = [
                (n, d)
                for (n, d) in field_def._cont._dict.items()
                if not any(str(n).startswith(denied) for denied in DENY_LIST_CHOICE)
            ]
            alt_name, alt_def = random.choice(opts)

        choice_inst = _generate_valid_subtree(alt_def, mut=mut)
        field_def.set_val((alt_name, choice_inst.get_val()))

    # Sequence of must have a size constraints which they satisfy
    # so we generate the minimal sequence of elements
    elif field_def.TYPE == TYPE_SEQ_OF:
        amt = (
            random.randint(field_def._const_sz.lb, field_def._const_sz.ub)
            if field_def._const_sz
            else 1
        )
        seq_of_el = [
            _generate_valid_subtree(field_def._cont, mut=mut).get_val()
            for _ in range(amt)
        ]
        field_def.set_val(seq_of_el)

    # Generate valid primitive value
    else:
        prim = _generate_valid_value(field_def, mut=mut)
        field_def.set_val(prim)

    return field_def


def _generate_valid_value(field_def, mut=False):
    # Make it non-transparent
    field_def.set_trans(False)
    cur = None

    if mut:
        cur = field_def.get_val()

    if field_def.TYPE == TYPE_ENUM:
        if cur is not None:
            options = [v for v in field_def._cont._index if cur != v]
        else:
            options = [v for v in field_def._cont._index]

        return random.choice(options) if options else cur

    elif field_def.TYPE == TYPE_INT:
        if field_def._const_val:
            lb, ub = field_def._const_val.lb, field_def._const_val.ub
            if mut and cur is not None:
                # Check for different choice
                if lb == ub:
                    return lb
                if cur == lb:
                    return random.randint(cur + 1, ub)
                if cur == ub:
                    return random.randint(lb, cur - 1)

                # Base case
                return random.choice(
                    [random.randint(lb, cur - 1), random.randint(cur + 1, ub)]
                )
            else:
                # Dont care
                return random.randint(lb, ub)

        # If no constraints are given, we just return 0 (or some other value)
        return 0

    elif field_def.TYPE == TYPE_BIT_STR:
        bitlen = field_def._const_sz.lb if field_def._const_sz else 8
        return (random.randint(0, 2**bitlen - 1), bitlen)

    elif field_def.TYPE == TYPE_OCT_STR:
        # containing constraints are mutually exclusive with size constraints
        if not field_def._const_cont:
            octlen = (
                random.randint(field_def._const_sz.lb, field_def._const_sz.ub)
                if field_def._const_sz
                else 8
            )
            return bytes(random.choices(range(256), k=octlen))
        # Pick type
        else:
            # Pick a random chance to just put in some random garbage
            containing_seq = field_def._const_cont
            inst = _generate_valid_subtree(containing_seq, mut=mut)

            # Serialize the subtree
            return inst.to_uper()

    elif field_def.TYPE == TYPE_NULL:
        return 0
    elif field_def.TYPE == TYPE_BOOL:
        # Must flip on choice
        if cur is not None:
            return not bool(cur)
        else:
            return random.choice([True, False])

    # We have covered all types, so this should not happen
    else:
        raise NotImplemented(f"Type {field_def.CLASS} not implemented")


def _find_addable_fields(node, path=[]):
    # This is the set of paths that are optional
    # leafs, which are reachable in the current message
    addable = []

    # Generally, there are 3 types of nodes that allow for
    # recursive descent: sequences, choices, and seq-of
    # 1. Sequences:
    #   - we can add fields to the sequence, which are not present
    #     and optional. (Mandatory fields must have been set before)
    #   - we can look into the fields that are already present and
    #     check their optional fields, if they are not present
    # 2. Choices:
    #   - if a choice is not set, we can add any of the alternatives
    #     that are not present yet (however, we can only pick one)
    #   - if a choice is set, we can look into the chosen alternative
    #     and check for optional fields that are not present yet
    # 3. Seq-of:
    #   - we can add elements to the sequence, if the size bounds are
    #     not reached yet (upper bound)
    #   - we can look into the elements that are already present
    #     recursively and check their optional fields

    # 1. Sequences
    if node.TYPE == TYPE_SEQ:

        # Check if the node is valid
        if node._val is not None:

            # Check all the optional fields
            #  a. that are not present yet
            #  b. that are present, but have optional fields
            if node._root_opt:
                for field in node._root_opt:

                    # 1.a Not present yet (optional field, which
                    #     ends our recursion, since we are at a leaf)
                    if node._val.get(field) is None:
                        field_def = node._cont[field]
                        new_path = path + [field]

                        # However, we have to account for some special cases
                        #  a The field can be a sequence, which is empty (not allowed)
                        #  b The field can be a choice
                        #    - Then we have to actually recursively look into the choices
                        #      and pick the first one that is not empty
                        #  c The field can be a seq-of or primitive (which is fine)

                        # a) Check if the sequence is empty, the standard
                        # likes to define them, but they are useless
                        if field_def.TYPE == TYPE_SEQ:
                            # There is at least one successor, so we can add the field
                            if (
                                field_def._root_opt or field_def._root_mand
                            ) and not field_def._val:
                                addable.append((new_path, field_def))

                        # b) Check if the choice is empty, then we can add any
                        elif field_def.TYPE == TYPE_CHOICE:

                            # The choice is not set so theoretically we can pick any
                            # NOTE: we however are only allowed to pick one (all options are
                            # mutually exclusive, so for our purposes we can pick the first one,
                            # but later we exclude this and pick randomly)

                            # ------------------------------------------------------------------
                            for choice in field_def._cont:
                                choice_def = field_def._cont[choice]
                                new_path = path + [field, choice]
                            # ------------------------------------------------------------------

                            # SEQ-OF is special, if we have it in here, we must
                            # first add the seq-of element. Later we can add the
                            # elements to the seq-of, but the container must exist
                            # in the first place.
                            if choice_def.TYPE == TYPE_SEQ_OF:
                                # We can add the first element, since it is empty
                                addable.append((new_path, choice_def))

                            else:
                                addable.extend(
                                    _find_addable_fields(choice_def, new_path)
                                )

                        # Primitives and seq-of are the same
                        else:
                            addable.append((new_path, field_def))

                    # b) The optional field is already set, so we can look into it
                    #    and check for nested optional fields.
                    else:
                        field_def = node._cont[field]
                        new_path = path + [field]
                        # Check for nested optional fields
                        addable.extend(_find_addable_fields(field_def, new_path))

            # Now check all the mandatory fields (we have checked the optional ones,
            # even those that are already set)
            for field in node._root_mand:
                field_def = node._cont[field]
                new_path = path + [field]
                addable_rec = _find_addable_fields(field_def, new_path)
                addable.extend(addable_rec)

    # 2. Choices
    elif node.TYPE == TYPE_CHOICE:

        # We look into the choices one by one
        # if the choice is not present (again choosing the first one)
        if node._val is None:

            for choice in node._cont:
                choice_def = node._cont[choice]
                new_path = path + [choice]
                addable.extend(_find_addable_fields(choice_def, new_path))

        # Pick the current choice and go deeper
        # We do not modify the choice itself, but
        # extend the current choice with extra fields
        else:
            # The choice is a tuple (choice_name, value)
            # so it is alright to pick the _val[0]
            choice_def = node._cont[node._val[0]]
            new_path = path + [node._val[0]]
            choice_def.set_val(node._val[1])
            addable.extend(_find_addable_fields(choice_def, new_path))

    # 3. Seq-of
    elif node.TYPE == TYPE_SEQ_OF:
        # By the standard, we must have a size constraint
        # for seq-of, so we can only add elements if the size
        if node._const_sz:

            # a) Seq-of has space for more elements
            if node._val is not None:

                if len(node._val) < node._const_sz.ub:
                    # Add the next index, if there is a list (current len)
                    new_field = node._cont
                    new_path = path + [len(node._val)]
                    addable.append((new_path, new_field))

                # We reached the upper bound, so we cannot add more
                else:
                    pass

        # This should not happen, since the standard requires constraints
        else:
            raise ValueError("Sequence-of without size constraints")

        # For seq-of, we can also look into the elements that are already there
        # and check their optional fields
        if node._val is not None:
            for idx, _content in enumerate(node._val):

                # Sanity check: content must be non-empty
                if _content:
                    # Must set content to the field, to find the optional fields
                    new_field = node._cont
                    new_path = path + [idx]
                    new_field.set_val(_content)

                    # Check for nested optional fields recursively
                    addable_rec = _find_addable_fields(new_field, new_path)
                    addable.extend(addable_rec)

    # All other types (bitstr, octstr, int, enum, bool, null)
    # are leafs and do not have any children and cannot be extended
    # so we add them to the list of addable fields if they are not set
    else:
        if node._val is None and node._opt:
            addable.append((path, node))

    # Done, yield the paths we have found
    return addable


def _find_removable_fields(node, path=[]):
    # This is the set of paths that can be removed
    # while still yielding a valid message
    removable = []

    # 1. Sequences
    if node.TYPE == TYPE_SEQ:
        if node._val is not None:
            for field in node._val:
                if field in node._root_opt:
                    field_def = node._cont[field]
                    new_path = path + [field]

                    # Remove composite types only, since the base cases
                    # are covered in the main loop
                    if field_def.TYPE in [TYPE_SEQ, TYPE_SEQ_OF]:
                        removable.append((new_path, field_def))

                    # Recursively check for further removable fields
                    removable.extend(_find_removable_fields(field_def, new_path))
                else:
                    # We cannot remove mandatory fields
                    # but we can remove the fields inside
                    field_def = node._cont[field]
                    new_path = path + [field]
                    removable_rec = _find_removable_fields(field_def, new_path)
                    removable.extend(removable_rec)

    # 2. Choices
    elif node.TYPE == TYPE_CHOICE:
        if node._val is not None:
            choice_name = node._val[0]
            choice_def = node._cont[choice_name]
            new_path = path + [choice_name]

            # Recursively check
            removable.extend(_find_removable_fields(choice_def, new_path))

    # 3. Seq-of
    elif node.TYPE == TYPE_SEQ_OF:
        if node._val is not None:

            # Must satisfy the size constraints
            # (lower bound should be given for seq-of)

            lb = node._const_sz.lb if node._const_sz else 0

            rem_el = len(node._val) - lb
            if rem_el > 0:
                for idx in range(rem_el):
                    new_path = path + [idx]

                    # Remove composite types only, since the base cases
                    # are covered in the main loop
                    if node._cont.TYPE in [TYPE_SEQ, TYPE_SEQ_OF, TYPE_CHOICE]:
                        removable.append((new_path, node._cont))

                    # Or Recursively check inside for further removable fields
                    removable.extend(_find_removable_fields(node._cont, new_path))

    # 4. Primitive types (leaf nodes)
    else:
        if node._val is not None and node._opt:
            removable.append((path, node))

    return removable


def _has_modifiable_subfields(node, path=[]):
    return _find_modifiable_fields(node, path) != []


def _find_modifiable_fields(node, path=[]):
    # This is the set of paths that can be modified
    modifiable = []

    # 1. Sequences
    if node.TYPE == TYPE_SEQ:
        if node._val is not None:
            for field in node._val:
                field_def = node._cont[field]
                new_path = path + [field]

                # Recursively check for further modifiable fields
                modifiable.extend(_find_modifiable_fields(field_def, new_path))

    # 2. Choices
    elif node.TYPE == TYPE_CHOICE:
        if node._val is not None:
            choice_name = node._val[0]
            choice_def = node._cont[choice_name]
            new_path = path + [choice_name]

            # Try to modify the choice itself (generate a new subtree and append it
            # in place), if possible (at least another option, that is not sparing out).
            actual_opts = [
                v
                for v in node._cont._index
                if not any(str(v).startswith(denied) for denied in DENY_LIST_CHOICE)
            ]
            if len(actual_opts) > 1 and _has_modifiable_subfields(choice_def, new_path):
                modifiable.append((path, node))

            # Recursively check, since we might want to modify the children alone
            modifiable.extend(_find_modifiable_fields(choice_def, new_path))

    # 3. Seq-of
    elif node.TYPE == TYPE_SEQ_OF:
        if node._val is not None:
            for idx in range(len(node._val)):
                new_path = path + [idx]

                # Replace the element in the sequence
                if _has_modifiable_subfields(node._cont, new_path):
                    # modifiable.append((new_path, node._cont))

                    # Or Recursively check and replace inside for further modifiable fields
                    modifiable.extend(_find_modifiable_fields(node._cont, new_path))

    # 4. Enumerated
    elif node.TYPE == TYPE_ENUM:
        # Only to be selected, if we can switch
        if len(node._cont._index) > 1:
            modifiable.append((path, node))

    # 5. Primitive types (leaf nodes)
    else:
        if node._val is not None:
            modifiable.append((path, node))

    return modifiable


def _drop_at_path(msg_type, path):
    """Delete the component named by `path` from the message, for real.

    Walks the ROOT's value tree -- CHOICE is a ("name", value) tuple, SEQUENCE a dict -- and
    deletes the last key, then writes the whole tree back with set_val().  Returns True if
    something was actually removed.

    Anything short of this does not stick: pycrate's get_at() returns a view, so mutating the
    sub-object leaves the root's value (and therefore the re-encoding) untouched.
    """
    try:
        root = msg_type.get_val()
    except Exception:
        return False
    cur = root
    for k in path[:-1]:
        if isinstance(cur, tuple) and len(cur) == 2 and cur[0] == k:
            cur = cur[1]
        elif isinstance(cur, dict) and k in cur:
            cur = cur[k]
        else:
            return False
    if isinstance(cur, dict) and path[-1] in cur:
        del cur[path[-1]]
        try:
            msg_type.set_val(root)
        except Exception:
            return False
        return True
    return False


def mutate_remove(msg_type, payload):
    # Get the message
    msg_type.from_uper(payload)

    # Get a set of fields that can be removed from the message
    # this is a list of tuples (path, field_def)
    rem_cands = _find_removable_fields(msg_type, [])

    # Spare cannot be removed, so nothing to do at this point

    # Pick a field to remove **randomly**
    # (for now, we iterate over all fields,
    #  since we want to explore whether all
    #  things work correctly.)
    # print(f"[!] Removable candidates: {rem_cands}")

    if rem_cands:
        path, _ = random.choice(rem_cands)
        # print(f"applying removal {ind} at path {path} with field {field_def}")

        # Neither reset_val() NOR `del rem._val`.  Both clear _val on the object get_at()
        # hands back, and that is a bound VIEW: to_uper() re-encodes from the ROOT's nested
        # value tree, which neither touches.  Measured on a real 147 B RRCReconfiguration:
        # 147 B before, 147 B after, bytes identical -- so this operator removed nothing and
        # a third of the RRC mutation budget did no work at all.  (That is also why the
        # profiling branch could swap reset_val() for `del rem._val` and see output unchanged
        # on 127 of 128 execs -- there was no output to change.)
        #
        # Editing the root value and setting it back drops the component for real: same
        # message, 147 B -> 4 B.  It is also cheap, so the ~96ms grammar-DAG re-walk that
        # reset_val() cost is gone either way -- do NOT reintroduce reset_val() here.
        _drop_at_path(msg_type, path)

    # Serialize the message
    new_msg = msg_type.to_uper()
    return new_msg


def mutate_modify(msg_type, payload):
    # Get the message
    msg_type.from_uper(payload)

    # Get a set of fields that can be modified in the message
    # this is a list of tuples (path, field_def)
    _mod_cands = _find_modifiable_fields(msg_type, [])

    # Filter out all candidates that contain spare or messageClassExtension
    # and then also too short ones
    mod_cands = [
        (p, e)
        for (p, e) in _mod_cands
        if not any(str(p[-1]).startswith(denied) for denied in DENY_LIST_CHOICE)
        and len(p) > 2
    ]

    # Pick a field to modify **randomly**
    # (c.f. above)
    # print(f"[!] Modifiable candidates: {mod_cands}")

    while len(mod_cands) > 0:
        ind = random.randint(0, len(mod_cands) - 1)
        path, field_def = mod_cands[ind]
        mod_cands.pop(ind)

        # a. Generate valid subtree for the new field
        new_val = _generate_valid_subtree(field_def, mut=True, top_lvl=True)

        # c. Modify the field in the parent
        new_val_c = new_val.get_val()
        # print(f"Sel: {path} -> {field_def}: {new_val_c}")

        msg_type.from_uper(payload)

        # b. Retrieve the element that should contain
        # the new field (i.e. the parent)
        try:
            # Might fail due to inconsistency in pycrate :(
            msg_type.set_val_at(path, new_val_c)
        except:
            # Try another one
            continue

        break

    # Serialize the message
    new_msg_b = msg_type.to_uper()

    return new_msg_b


def rrc_mutate(ch_id: int, payload: bytes):

    # Depending on the ch_id, pick the correct schema
    if ch_id == 0:
        msg_type = NR_RRC_Definitions.BCCH_BCH_Message
    elif ch_id == 1:
        msg_type = NR_RRC_Definitions.BCCH_DL_SCH_Message
    elif ch_id == 2:
        msg_type = NR_RRC_Definitions.DL_CCCH_Message
    elif ch_id == 3:
        msg_type = NR_RRC_Definitions.DL_DCCH_Message
    elif ch_id == 4:
        msg_type = NR_RRC_Definitions.PCCH_Message

    mut_type_dict = {0: mutate_add, 1: mutate_modify, 2: mutate_remove}

    THRESH = 10

    # Might be too short to remove
    if len(payload) < THRESH:
        mutation_type = random.choice([0, 1])
        mut_type_dict.pop(2)
    else:
        mutation_type = random.randint(0, 2)

    new = mut_type_dict[mutation_type](msg_type, payload)
    mut_type_dict.pop(mutation_type)

    # (2) If the initial mutation fails, try another one
    if new == payload and len(mut_type_dict) > 0:
        remaining_mutations = list(mut_type_dict.keys())
        new_mutation_type = random.choice(remaining_mutations)

        new = mut_type_dict[new_mutation_type](msg_type, payload)
        mut_type_dict.pop(new_mutation_type)

    # (3) Could be too late
    if new == payload and len(mut_type_dict) > 0:
        remaining_mutations = list(mut_type_dict.keys())
        new_mutation_type = random.choice(remaining_mutations)

        new = mut_type_dict[new_mutation_type](msg_type, payload)

    # We messed up modifying
    # elif new == payload:
    #     raise ValueError("did not do anything")

    return new


if __name__ == "__main__":
    # for msg, payl in DL_CCCH_MSG.items():
    #     print(f" == ADD {msg} == ")
    #     ret = payl
    #     while True:
    #         new_ret = mutate_add(NR_RRC_Definitions.DL_CCCH_Message, ret)

    #         # Fixpoint reached
    #         if new_ret == ret:
    #             break

    #         print("NEXT ITER")
    #         ret = new_ret

    #     print(f" == REMOVE {msg} == ")
    #     mutate_remove(NR_RRC_Definitions.DL_CCCH_Message, payl)

    #     print(f" == MODIFY {msg} == ")
    #     mutate_modify(NR_RRC_Definitions.DL_CCCH_Message, payl)

    # for msg, payl in DL_SCH_MSG.items():
    #     print(f" == ADD {msg} == ")
    #     ret = payl
    #     while True:
    #         new_ret = mutate_add(NR_RRC_Definitions.BCCH_DL_SCH_Message, ret)

    #         # Fixpoint reached
    #         if new_ret == ret:
    #             break

    #         print("NEXT ITER")
    #         ret = new_ret

    for msg, payl in DL_DCCH_MSG.items():
        print(f" == ADD {msg} == ")
        ret = payl
        while True:
            new_ret = mutate_remove(NR_RRC_Definitions.DL_DCCH_Message, ret)
            # new_ret = mutate_add(NR_RRC_Definitions.DL_DCCH_Message, ret)

            # Fixpoint reached
            if new_ret == ret:
                print("FIXPOINT")
                x = NR_RRC_Definitions.DL_DCCH_Message
                x.from_uper(new_ret)
                print(x.show())
                input()
                break

            print("NEXT ITER")
            ret = new_ret

    # for msg, payl in PCCH_MSG.items():
    #     print(f" == ADD {msg} == ")
    #     ret = payl
    #     while True:
    #         new_ret = mutate_modify(NR_RRC_Definitions.PCCH_Message, ret)

    #         # Fixpoint reached
    #         # if new_ret == ret:
    #         #     x = NR_RRC_Definitions.PCCH_Message
    #         #     x.from_uper(new_ret)
    #         #     print("FIXPOINT")
    #         #     print(x.show())
    #         #     print(ret)
    #         #     input()
    #         #     break

    #         x = NR_RRC_Definitions.PCCH_Message
    #         x.from_uper(new_ret)

    #         # print(x.show())
    #         # print(ret)
    #         ret = new_ret

    # for msg, payl in BCH_MSG.items():
    #     print(f" == ADD {msg} == ")
    #     ret = payl
    #     while True:
    #         new_ret = mutate_remove(NR_RRC_Definitions.BCCH_BCH_Message, ret)
    #         # new_ret = mutate_add(NR_RRC_Definitions.BCCH_BCH_Message, ret)

    #         # Fixpoint reached
    #         if new_ret == ret:
    #             print("FIXPOINT")
    #             x = NR_RRC_Definitions.BCCH_BCH_Message
    #             x.from_uper(new_ret)
    #             print(x.show())
    #             print("should be reached right away, as we have no optional fields")
    #             break

    #         print("NEXT ITER")
    #         ret = new_ret
