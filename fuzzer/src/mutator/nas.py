import random
from pycrate_mobile.NAS5G import *
from pycrate_mobile.TS24007 import (
    IE,
    Type6LVE,
    Type6TLVE,
    Type1TV,
    Type1V,
    Type2,
    Type4LV,
    Type4TLV,
)
from pycrate_core.base import Uint, Buf, Atom, String
from pycrate_core.elt import Envelope, Alt, Sequence, Array, Element
from pycrate_mobile.TS24008_IE import BufBCD

# PAYL = b"~\002\255\333\361\254\003~\000h\001\000G.\001\001\302\021\000\t\001\000\00611\001\001\377\001\006\003\364$\003\364$)\005\001\n-\000\003\"\001\001y\000\006\001 A\001\001\t{\000\017\200\000\r\004\b\b\b\b\000\r\004\b\b\004\004%\t\binternet\022\001"
# PAYL = b"~\x02\x00\x00\x00\x00\x00~\x00]\x00\x01\x02\x00\x00\xe16\x01\x02"
PAYL = b"~\000X"
MAX_IE_LEN = 1024
RAND_PAYL_BYTES = 256
RAND_STR_LEN = 32

UNSUPPORTED_FIELDS = ["UESecCap", "EAPMsg", "EAP"]

# The NAS security envelope.  The DRIVER recomputes both on every send -- fill_nas_mm ->
# plug_sm_and_encrypt re-integrity-protects the message against the LIVE context -- so a
# mutation here is overwritten before the message reaches the air and that exec tests
# nothing.  Measured over 74 NAS fills before this list existed: 13 (18%) of all mutations
# landed only on MAC/Seqn and were neutralised.
#
# This is NOT "these fields are uninteresting".  A wrong MAC is very interesting -- it is
# just not reachable from here, because making the MAC right is the driver's entire job (a
# seed carrying a stale one is dropped below NAS and never parsed).  Testing integrity
# failure means telling the driver to emit a bad MAC, not letting the mutator scribble on
# one that is about to be overwritten.
RECOMPUTED_BY_DRIVER = ["MAC", "Seqn"]

SKIP_FIELDS = ["spare", "L", "Len", "T"] + RECOMPUTED_BY_DRIVER
# Aggressive mode deliberately puts the autocomputed L/T/Len back in play, but the envelope
# stays out even there: it is recomputed unconditionally, so no mode makes it reachable.
AGGRESSIVE_MUT = ["spare"] + RECOMPUTED_BY_DRIVER


def _has_transparent_parent(container: Element):
    env = container._env
    while env is not None:
        if env.get_trans():
            return True
        env = env._env

    return False

def _set_parent_transparency(container: Element, trans: bool):
    env = container._env
    while env is not None:
        env.set_trans(trans)
        env = env._env

def _find_addable_fields(container: Element, path=[], agressive_mut: bool = False):
    # Addable fields are those, that are transparent
    # while we can still recuse into the children of
    # non-transparent fields
    addable = []

    # Skip the spare field, L and T (autogen)
    to_skip = AGGRESSIVE_MUT if agressive_mut else SKIP_FIELDS
    if container is None or container._name in to_skip:
        return []

    # Now we actually have a non-transparent field
    # so we can look into its children.
    if isinstance(container, Envelope):
        # Get all the field names in the container
        for field_name in container._by_name:
            try:
                # We have it already, so we can check the children but not ourselves
                field = container._content[container._by_name.index(field_name)]

                # Workaround for bug in pycrate (not setting the right length)
                if container._name in UNSUPPORTED_FIELDS:
                    continue

                if field is None:
                    continue

                rec_addable = _find_addable_fields(field, path = path + [field._name], agressive_mut=agressive_mut)
                addable.extend(rec_addable)
            except:
                # We don't have it, so we can add ourselves
                addable.append(path + [field_name])

    elif isinstance(container, (Uint, Buf, BufBCD, Atom)):
        # Only transparent atoms can be added
        if container.get_trans() or _has_transparent_parent(container):
            addable.append(path)

    elif isinstance(container, Alt):
        # The choice is non-transparent, but we have to check the actual val
        alt_val = container.get_alt()

        rec_addable = _find_addable_fields(alt_val, path = path, agressive_mut=agressive_mut)
        addable.extend(rec_addable)

    elif isinstance(container, (Array, Sequence)):
        # We can add to the array or sequence, if there is space
        size = container.get_len()
        el_count = container.get_num()

        # Add one more element if the size constraints permit
        if size < MAX_IE_LEN:
            addable.append(path + [el_count])

    else:
        # Unreachable
        print(f"[!!!] Unhandled Field {container}")
        return []

    return addable


def _find_modifiable_fields(container: Element, path=[], agressive_mut: bool = False):
    # Modifiable fields are those, that are not transparent
    modifiable = []

    # Skip the spare field, L and T, since we don't want to modify them
    # as they are autocomputed
    to_skip = AGGRESSIVE_MUT if agressive_mut else SKIP_FIELDS
    if container is None or container._name in to_skip:
        return []

    # Skip over transparent fields, since they are not present in the message
    if container.get_trans():
        return []

    # This is the `struct` type
    if isinstance(container, Envelope):

        # Get all the field names in the container
        # and iterate over them.
        for field_name in container._by_name:
            # Pass only if the field is present in the container (pre-requisite
            # to be modifiable)
            try:
                field = container._content[container._by_name.index(field_name)]
            except:
                continue

            # Cannot modify the type field of a mm message, as this requires
            # to change all the contents. This should stay fixed.
            if container._name in ["5GMMHeader", "5GMMHeaderSec", "EAPMsg"] and field._name in [
                "Type",
                "EPD",
                "EAP"
            ]:
                continue

            # We cannot modify the envelope, but we can modify
            # its children (since an envelope is a container)
            new_path = path + [field._name]
            modifiable_rec = _find_modifiable_fields(field, new_path, agressive_mut=agressive_mut)
            modifiable.extend(modifiable_rec)

    # Atoms are the only base fields that can be modified
    # since they contain actual values. The rest is containers
    elif isinstance(container, (Uint, Buf, BufBCD, Atom)):
        # Exception: SecHdr == 0, should not be changed
        if not container._name in ["SecHdr"]:
            # Name already added, just append the path
            modifiable.append(path)

    elif isinstance(container, Alt):
        # We can modify the Alt field, or the children
        # but let's not modify the alt only for now
        modifiable.append(path)

        alt_val = container.get_alt()
        if isinstance(alt_val, (Uint, Buf, BufBCD, Atom)):
            new_path = path + [alt_val._name]
            modifiable.append(new_path)
        else:
            # Recurse into the alt field
            modifiable_rec = _find_modifiable_fields(alt_val, path, agressive_mut=agressive_mut)
            modifiable.extend(modifiable_rec)

    # Array: list of `immutable` fields, which should be still modifiable for us
    # Sequence: Special element, which acts as a container for
    # a list of instances,  cloned from a mutable template el
    # which can be any of the base types
    elif isinstance(container, (Array, Sequence)):
        # Modification is possible for each element in the array
        el_count = container.get_num()

        for idx in range(el_count):
            new_path = path + [idx]

            # Get the element at the index
            el = container[idx]

            # Recurse into the element
            modifiable_rec = _find_modifiable_fields(el, new_path, agressive_mut=agressive_mut)
            modifiable.extend(modifiable_rec)

    else:
        print(f"[!!!] Unhandlesd Field {container}")
        return []

    return modifiable


def _find_removable_fields(container: Element, path=[], agressive_mut: bool = False):
    # Removable fields are non-transparent fields that are present
    removable = []

    to_skip = AGGRESSIVE_MUT if agressive_mut else SKIP_FIELDS
    if container is None or container._name in to_skip:
        return []

    # Transparent containers need not to be iterated
    if container.get_trans():
        return []

    if isinstance(container, Envelope):
        for field_name in container._by_name:
            # Get the field
            try:
                field = container._content[container._by_name.index(field_name)]
            except:
                continue

            rec_removable = _find_removable_fields(field, path + [field._name], agressive_mut=agressive_mut)
            removable.extend(rec_removable)

    elif isinstance(container, Alt):
        alt_val = container.get_alt()
        rec_removable = _find_removable_fields(alt_val, path, agressive_mut=agressive_mut)
        removable.extend(rec_removable)

        # if container.DEFAULT_TRANS == False:
        # removable.append(path + [container.get_sel()])

    elif isinstance(container, (Uint, Buf, BufBCD, Atom)):
        # We can only remove fields which are optional in the first place
        if container.DEFAULT_TRANS == True:
            removable.append(path)

    elif isinstance(container, (Array, Sequence)):
        # Get the el count
        n_els = container.count()

        # We want to not have less than 0 elements
        if n_els > 0:

            for i in range(n_els):
                # Either modify the subfields
                rec_removable = _find_removable_fields(container[i], path + [i], agressive_mut=agressive_mut)
                removable.extend(rec_removable)

                # Or remove the element altogether
                removable.append(path + [i])

        # Or remove the list, if possible
        if container.DEFAULT_TRANS == True:
            removable.append(path + [container._name])

    return removable


def _generate_valid_field(container: Element, agressive_mut: bool = False):
    # Take a container and modify in place to have
    # valid sub-trees and set the minimum amount

    # 1. Set transparency, since influences bl computation
    container.set_trans(False)

    if isinstance(container, Envelope):
        for field in container._content:
            # Skip autocomputed fields, setting them would
            # lead to issues with buffers (although that
            # could also be an interesting evaluation).
            to_skip = AGGRESSIVE_MUT if agressive_mut else SKIP_FIELDS
            if field._name in to_skip:
                continue

            # Only recurse if it is not transparent by default
            # i.e. only do the mimimal mutation.
            if field.DEFAULT_TRANS == False:
                container.set_val({field._name: _generate_valid_field(field, agressive_mut=agressive_mut)})

    elif isinstance(container, Alt):
        # Read the field based on the type that has been set previously
        alt_field = container.get_alt()
        alt_val = _generate_valid_field(alt_field, agressive_mut=agressive_mut)

        # Set the field after generation
        alt_field.set_val(alt_val)

    elif isinstance(container, Sequence):
        # Get the template, and clone it!
        template = container._tmpl.clone()

        # Skip if too large
        if container.get_len() > MAX_IE_LEN:
            return

        template_value = _generate_valid_field(template, agressive_mut=agressive_mut)

        # Set and append
        template.set_val(template_value)
        container.append(template)

    elif isinstance(container, Array):
        # Get the template
        template = container._tmpl.clone()

        if container.get_len() > MAX_IE_LEN:
            return

        template_value = _generate_valid_field(template, agressive_mut=agressive_mut)

        container.append(template_value)

    # This is where we actually fuzz individual fields
    elif isinstance(container, Atom):
        # Random integer
        if isinstance(container, Uint):
            container.set_val(random.randint(0, (2**container._bl) - 1))

        # Random byte string
        elif isinstance(container, Buf):
            bl = container._bl
            # Only set, if the bl *is automatically determined*
            if bl is None or (bl == 0 and container._blauto is not None):
                gen_bytes = random.randint(0, RAND_STR_LEN)
            else:
                gen_bytes = container.get_bl() >> 3
            container.set_val(random.randbytes(gen_bytes))

        # random utf8/ascii string
        elif isinstance(container, String):
            container.set_val(
                "".join(chr(random.randint(0x20, 0xD7FF)) for _ in range(RAND_STR_LEN))
            )


        else:
            print(f"[!!!] Unhandled {container}")
            return

    else:
        print(f"[!!!] Unhandled Field {container}")
        return

    # Return the set value
    return container.get_val()


# Generate a valid subtree for the given path
# by creating a new instance of the element at
# the given path and fuzz new fields that are
# added in the process.
def _generate_valid_subtree(container: Element, path, agressive_mut: bool = False):
    # top_level = container

    # Traverse the path to get to the element
    for idx, field in enumerate(path):
        if isinstance(field, int):
            # We traverse into a seq/array element
            if idx < len(path) - 1:
                container = container[field]
            # We create a new element, so let's not do anything
        elif isinstance(container, Alt):
            container = container[field]
        else:
            container = container._content[container._by_name.index(field)]

    # 1. Make the container non-transparent (bl constraints)
    container.set_trans(False)
    # Also do it for the parents
    _set_parent_transparency(container, False)

    # We only handle IEs here, if not, just go ahead
    # with the field generation, which is one-shot.
    if not isinstance(container, IE):
        _generate_valid_field(container, agressive_mut=agressive_mut)

    else:
        # IEs are envelopes that have _IE_stat for describing
        # the IE structure. We use this to set the fields to
        # some value. For all the others, we can just set the `V` to
        # some random value in bounds.
        if isinstance(container._IE_stat, Envelope):

            val_dict = {}
            for field in container._IE_stat:
                to_skip = AGGRESSIVE_MUT if agressive_mut else SKIP_FIELDS
                if field._name in to_skip:
                    continue

                if field.DEFAULT_TRANS == True:
                    continue

                val_dict[field._name] = _generate_valid_field(field, agressive_mut=agressive_mut)

            # Instantiate the IE as new, set the values inside
            container.set_IE(name=container._name, val=val_dict)

        elif isinstance(container._IE_stat, Sequence):
            # The standard is properly implemented, so we can't really give
            # any clear upper bound. For this reason, we set a sane
            # bound to MAX_IE_LEN.
            if container.get_len() > MAX_IE_LEN:
                return

            # Get the template
            templ = container._IE_stat._tmpl.clone()
            val_temp = _generate_valid_field(templ, agressive_mut=agressive_mut)

            # Generate the IE and set the template
            container.set_IE(name=container._name)
            templ.set_val(val_temp)

            container._IE.append(templ)

        elif isinstance(container._IE_stat, Array):
            # Get template and set the value only (because it is an immuable array)
            # Get the template
            templ = container._IE_stat._tmpl.clone()
            val_temp = _generate_valid_field(templ, agressive_mut=agressive_mut)

            if container.get_len() > MAX_IE_LEN:
                return

            container.set_IE(name=container._name)
            container._IE.append(val_temp)

        elif isinstance(container._IE_stat, (Uint, Buf, BufBCD, Atom)):
            # Set the value to the default value
            if isinstance(container._IE_stat, (Buf, BufBCD)):
                container.set_val({"V": random.randbytes(RAND_STR_LEN)})

        # Freifahrts-Schein to do whatever we like
        elif isinstance(container, (Type6TLVE, Type6LVE)):
            # Length is specified in 2 bytes, so yeet out a message
            container.set_val(
                {"V": random.randbytes(random.randint(0, RAND_PAYL_BYTES))}
            )
        elif isinstance(container, (Type1TV, Type1V)):
            # Easy handling: it is just 4 bits (so hard code)
            container.set_val({"V": random.randint(0, 15)})
        elif isinstance(container, Type2):
            # Type 2 is just the IE tag, no payload can be set
            pass
        elif isinstance(container, (Type4TLV, Type4LV)):
            container.set_val(
                {"V": random.randbytes(random.randint(0, RAND_PAYL_BYTES))}
            )

        elif isinstance(container._IE_stat, Alt):
            print("Cannot have an Alt at the top level (must be an Envelope!)")
        else:
            print(f"Unhandled Field {container}")


def _modify_field(container: Element, path):
    # Traverse the path to get to the element
    try:
        for field in path:
            # An Alt addressed BY THE NAME OF ITS SELECTED ALTERNATIVE.  _find_modifiable_
            # fields emits such a path whenever the selected alternative is an atom, and
            # `container[name]` does not resolve it -- pycrate's Alt has no __getitem__ for
            # a string, so the traversal raised, this branch printed, and the mutation was
            # a silent no-op.  Measured cost: 73/3000 runs (2.4%) wasted plus the stderr
            # noise.  get_alt() is what that name refers to, so descend into it.
            if isinstance(container, Alt) and not isinstance(field, int):
                alt = container.get_alt()
                if getattr(alt, "_name", None) == field:
                    container = alt
                    continue
            if isinstance(field, int) or isinstance(container, Alt):
                container = container[field]
            else:
                container = container._content[container._by_name.index(field)]
    except Exception as e:
        print(f"[!!!] modify_field: container={container} path={path}\n{e}")
        return


    # Now, modify it
    if isinstance(container, IE):
        print("[!!!] Hmm, why do we modify an IE and not a field?")
        return

    # This is where we actually fuzz individual fields
    if isinstance(container, Atom):
        # Random integer
        if isinstance(container, Uint):
            if container._name == "SecHdr":
                if container.get_val() == 0:
                    # if it was zero, keep it (otherwise we get the encoding wrong
                    # at the executor, which assumes that the packet is encapsulating
                    # another one).
                    pass
                else:
                    # Change the ID if it was already different from 0
                    container.set_val(random.randint(1, (2**container._bl) - 1))
            else:
                container.set_val(random.randint(0, (2**container._bl) - 1))

        # Random byte string
        elif isinstance(container, Buf):
            # `_blauto is not None` alone: a variable-length Buf that is CURRENTLY EMPTY has
            # get_bl() == 0 == DEFAULT_BL, so the old `bl != DEFAULT_BL` conjunct sent it
            # down the else branch, which reuses the old length -- gen_bytes = 0, set_val(b'')
            # -- a permanent no-op.  Such a field could never grow from empty, which is
            # every Buf('unk') / Buf('none', bl=0) DEFAULT alternative and every empty TLV V
            # in the message set.
            if container._blauto is not None:
                gen_bytes = random.randint(0, RAND_STR_LEN)
            # Otherwise, re-use the old bitlen
            else:
                gen_bytes = container.get_bl() >> 3
            container.set_val(random.randbytes(gen_bytes))

        # random utf8/ascii string
        elif isinstance(container, String):
            container.set_val(
                "".join(
                    chr(random.randint(0, 0x10FFFF))
                    for _ in range(random.randint(0, RAND_STR_LEN))
                )
            )

        else:
            print(f"[!!!] Unhandled {container}")
            return

    elif isinstance(container, Envelope):
        # For each field: modify
        for field_name in container._by_name:
            try:
                field = container._content[container._by_name.index(field_name)]

                # Skip modification is not required
                if field.get_trans():
                    continue

                # Recurse into all
                _modify_field(field, [])
            except:
                continue

    elif isinstance(container, Alt):
        # Pick the alternative and modify
        alt_val = container.get_alt()

        # It must be an atom, otherwise the field would
        # not have been found.
        _modify_field(alt_val, [])

    elif isinstance(container, (Array, Sequence)):
        print("[!!!] Array sequences unexpected: extend by the field!")
        return
    else:
        print(f"[!!!] Unhandled {container}")
        return


def _remove_field(container: Element, path):
    # Note: transparency of certain elements within the Sequence's content is not
    # handled. Elements within the content must not be made transparent (e.g. with
    # set_trans()), but must be remove()d instead.

    # Traverse the path to get to the element
    for idx, field in enumerate(path):
        if isinstance(container, Alt):
            # Skip the path and pick the selection
            container = container[field]
        elif isinstance(field, int):
            # We delete at arbitrary positions, this happens if we iterate
            # mutations, like we do in our tests
            max_ind = min(field, container.get_num() - 1)
            if idx == len(path) - 1:
                del container[max_ind]
            else:
                container = container[max_ind]
        else:
            container = container._content[container._by_name.index(field)]

    # Corresponds to the field being optional
    if container.DEFAULT_TRANS == True:
        # Actually remove
        container.set_trans(True)


def mutate_add(x: Element, agressive: bool = False):
    # First find the fields and then pick one
    addable = _find_addable_fields(x, path = [], agressive_mut=agressive)
    # print(f"<+> adddable: {addable}")

    if addable:
        add = random.choice(addable)
        # print(f"<+> adding: {add}")

        # Mutate the message
        _generate_valid_subtree(x, add, agressive_mut=agressive)

    # Retry, but be aggressive with fields this time for sure
    else:
        addable = _find_addable_fields(x, path = [], agressive_mut=True)

        if addable:
            add = random.choice(addable)

            # Mutate the message
            _generate_valid_subtree(x, add, agressive_mut=True)

def mutate_modify(x: Element, agressive: bool = False):
    # Find modifiable fields and pick one
    modifiable = _find_modifiable_fields(x, agressive_mut=agressive)
    # print(f"modifiable: {modifiable}")

    # Must be non-empty
    if modifiable:
        mod = random.choice(modifiable)
        # print(f"<~> modifying: {mod}")

        # Mutation
        _modify_field(x, mod)

    # Again, retry but agressive
    else:
        # _find_MODIFIABLE_fields, not _find_ADDABLE_fields.  Addable paths point at fields
        # that are absent or transparent, i.e. exactly the ones _modify_field must not touch:
        # set_val() on a fixed-length Buf that is not there raises an EltErr which nothing
        # catches, so it escapes fuzz() and kills the afl-fuzz worker rather than wasting one
        # exec.  Seen as "SMFIPv6LinkLocalAddr [_chk_val]: val length underflow, 0 bytes
        # instead of 16".  Aggressive widens the same MODIFIABLE search, which is what this
        # fallback was reaching for.
        modifiable = _find_modifiable_fields(x, agressive_mut=True)
        if modifiable:
            mod = random.choice(modifiable)
            _modify_field(x, mod)


def mutate_remove(x: Element, agressive: bool = False):
    # Removable elements
    # Lets not do aggressive mutations here
    removable = _find_removable_fields(x)
    # print(f"removable: {removable}")

    # Must be non-empty
    if removable:
        rem = random.choice(removable)
        # print(f"<-> removing: {mod}")

        # Mutation
        _remove_field(x, rem)


# We can essentially re-apply our implementation
def sm_mutate(payl: bytes):
    return mm_mutate(payl)


def mm_mutate(payl: bytes, is_retrying:int=0):
    (x, _) = parse_NAS5G(payl, inner=True, sec_hdr=True, null_cipher=True)

    if x is None:
        # Cannot parse: we bricked the pycrate lib parsing :)
        # So the best we can let the fuzzer figure out that this mutation did
        # not cut it and we cannot get new coverage from the seed.
        return payl

    # We can actually do something about it
    mut_dict = {0: mutate_add, 1: mutate_modify, 2: mutate_remove}

    # Threshold, 10 bytes for the minimum length
    THRESH = 10
    msg_len = len(payl)

    # Don't make the message too short
    if msg_len < THRESH:
        mut_dict.pop(2)

    # remove the type
    # print(f"avail: {list(mut_dict.keys())}")
    mut_type = random.choice(list(mut_dict.keys()))

    is_agressive = random.random() < 0.05

    mut_dict[mut_type](x, agressive=is_agressive)
    mut_dict.pop(mut_type)

    res_bytes = x.to_bytes()

    # try again, if no modification is possible, 
    # stop after at most 2 iterations
    while len(mut_dict) > 0 and res_bytes == payl:
        # print(f"avail: {list(mut_dict.keys())}")
        mut_type = random.choice(list(mut_dict.keys()))

        mut_dict[mut_type](x)
        res_bytes = x.to_bytes()

        # remove since we are done with this type
        mut_dict.pop(mut_type)

    if res_bytes == payl:
        if is_retrying < 3:
            return mm_mutate(payl, is_retrying=is_retrying+1)
        else:
            print("[!] No grammar mutation possible after 3 iterations (NOP)!")
            print(f"[PAYL] {payl}")
            return payl

    # A mutant the driver cannot RE-PARSE never reaches the NAS parser, so it is not a test
    # of anything.  dl_context_fill has to rebuild the message against the live context
    # (fill_nas_mm -> plug_sm_and_encrypt); when the mutation has destroyed the message
    # identity that raises ValueError('No handler for NAS MM'), the driver falls back to the
    # seed's CAPTURED bytes, and those carry a stale MAC and COUNT -- so the modem discards
    # them below NAS.  The exec burns a full run and tests nothing.
    #
    # Retry rather than ship it.  This does NOT stop malformed NAS being tested: the
    # rrc_only path injects a mutated RRC SDU verbatim, with no re-encode, and that is where
    # byte-level malformation belongs.  This path is the GRAMMAR one, and its inputs are
    # only worth producing if they can survive the re-encode.
    try:
        reparsed, _err = parse_NAS5G(res_bytes, inner=True, sec_hdr=True, null_cipher=True)
    except Exception:
        reparsed = None
    if reparsed is None:
        if is_retrying < 3:
            return mm_mutate(payl, is_retrying=is_retrying+1)
        return payl

    # Done
    return res_bytes


if __name__ == "__main__":
    # Initialize the NAS5G message
    x, r = parse_NAS5G(PAYL, inner=True, sec_hdr=True, null_cipher=True)
    # print(x.show())

    iter = 0
    while True:

        addable = _find_addable_fields(x,path =  [], agressive_mut=True)
        # modifiable = _find_modifiable_fields(x)

        print(f"[!] Found {len(addable)} addable fields")
        # print(f"[!] Found {len(modifiable)} modifiable fields")
        for idx, add in enumerate(addable):
            print(f"{idx}: {add}")
            _generate_valid_subtree(x, add, True)
            print(x.show())
            # print(len(x.to_bytes()))

        if len(addable) == 0:
            break

        iter += 1

    exit()
    print(f"[i] Saturated Message after {iter} iterations")
    print(f"[i] Modifying Message now")

    max_mod_iter = 10

    while max_mod_iter > 0:

        modifiable = _find_modifiable_fields(x, [], True)
        print(f"[!] Found {len(modifiable)} modifiable fields")

        for idx, mod in enumerate(modifiable):
            if mod[-1] == "OpCode":
                continue
            print(f"{idx}: {mod}")
            try:
                _modify_field(x, mod)
            except:
                print("modified alternative that was changed")
            # print(x.show())
            print(len(x.to_bytes()))

        max_mod_iter -= 1

    removable = _find_removable_fields(x)
    print(f"[!] Found {len(removable)} removable fields")
    while len(removable) > 0:

        removable = _find_removable_fields(x)
        print(f"[!] Found {len(removable)} removable fields!")

        for idx, rem in enumerate(removable):
            print(f"{idx}: {rem}")
            _remove_field(x, rem)
            # print(x.show())
            print(len(x.to_bytes()))

    print(x.show())
    print("DONE")
