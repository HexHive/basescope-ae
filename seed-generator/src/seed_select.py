# seed_select.py -- corpus selection by COVERAGE OF OBSERVED BEHAVIOUR.
#
# The older strategies in trace_seeds.py select on the INPUT side only: connect_all_nodes()
# emits the shortest path to every state, build_fuzzing_corpus() does weight-decayed random
# walks.  Both call `label.split("/")[0]` and throw the model's OUTPUT away, so neither can
# prefer a transition because of what the UE actually replied.
#
# Measured consequence on the shipped QUECTEL model (164 states, 8856 edges, 85 distinct
# outputs) with its 60 shipped seeds:
#
#     state cover   95/164 (58%)      output cover  19/85 (22%)
#     22% of seeds have a state-set strictly contained in another seed's
#     24/60 seeds ever elicit SecurityModeComplete
#
# i.e. 78% of the behaviour the learner found was never exercised by the corpus the fuzzer
# starts from, and a structure-aware mutator cannot recover it: it edits FIELDS WITHIN a
# message, it does not invent the message SEQUENCE that reaches a new state.  The sequence
# comes from the seed.
#
# WHY OUTPUT COVER IS THE TARGET AND STATE COVER IS THE BY-PRODUCT.  In a Mealy machine two
# states are distinct BECAUSE some suffix yields different outputs, so covering the outputs
# covers the behaviour that distinguishes the states; the converse does not hold.  Empirically
# states also saturate early and cheaply (97% by 100 seeds) while outputs are the binding
# constraint (48% at the same point), and outputs are directly OBSERVED whereas states are
# the learner's inference.  So: drive on outputs, report states.
import collections
import heapq
import re

#: Outputs seen on at most this many edges count as RARE.  82% of edges in the reference
#: model yield a bare EPSILON and 58 of 85 outputs appear on <=2 edges, so without a rarity
#: notion a greedy selector spends its whole budget on the boring majority.
RARE_MAX_EDGES = 4

#: A reply that unlocks the post-security surface.  Half the known-reachable crash sites are
#: "after security", and a seed that never establishes it cannot reach them.
GATE_OUTPUT_SUBSTR = "SecurityModeComplete"


def input_base_map(inputs):
    """Map each input symbol to its SECURITY-HEADER-INDEPENDENT base.

    The alphabet encodes the NAS security header type as a trailing digit per hyphen token:
    IdentityRequest0/2/4, SecurityModeCommand0..4, DLNASTransport0/2-SM-... .  Those five
    SecurityModeCommand variants reach the same handler, so requiring all of them wastes
    seeds that should be buying a message type nothing has sent yet.

    Stripping digits blindly is wrong -- RRC-SIB1 and RRC-MIBSIB1 legitimately END in a
    digit and are not variants of an "RRC-SIB".  So the base is only accepted when at least
    TWO alphabet symbols collapse onto it, which is what makes a family a family.  Derived
    from the data, so a model with different naming degrades to identity rather than to
    silently merged symbols.
    """
    stripped = {s: "-".join(re.sub(r"\d+$", "", t) for t in s.split("-")) for s in inputs}
    counts = collections.Counter(stripped.values())
    return {s: (b if counts[b] >= 2 else s) for s, b in stripped.items()}


def _label(graph, u, v, key):
    raw = graph[u][v][key].get("label", "")
    return str(raw).replace('"', "").strip()


def split_label(label):
    """'RRC-Setup / EPSILON' -> ('RRC-Setup', 'EPSILON').

    The output half is what the rest of this module exists to keep."""
    inp, _, out = label.partition("/")
    return inp.strip(), out.strip()


def model_edges(graph):
    """[(u, v, key, input, output)] for every real edge.

    SELF-LOOPS ARE EXCLUDED, cycles are not.  A self-loop is a transition the learner tried
    and found inert -- same state, and on this model the two that exist (RRC-SIB1,
    RRC-Setup) also answer EPSILON; their surfaces have their own harness.  A longer cycle
    is a real behaviour, and three of this model's replies sit on nothing else, so the
    generator must be able to walk through cycles even though random walks could not.
    """
    out = []
    for u, v, key in graph.edges(keys=True):
        if u == "__start0" or u == v:
            continue
        i, o = split_label(_label(graph, u, v, key))
        out.append((u, v, key, i, o))
    return out


def initial_state(graph):
    return sorted(graph.successors("__start0"))[0]


def _bfs_tree(graph, start):
    """Shortest path (in EDGES, not weight) from start to every reachable state.

    Unweighted BFS on purpose: the security weighting used elsewhere biases which edge is
    cheap, and for reachability we want the shortest real sequence -- a longer seed costs
    calibration time in every instance of every campaign."""
    prev = {start: None}
    q = collections.deque([start])
    while q:
        u = q.popleft()
        for uu, v, key in graph.out_edges(u, keys=True):
            if v in prev or v == u:
                continue
            i, o = split_label(_label(graph, u, v, key))
            prev[v] = (u, i, o, v)
            q.append(v)
    return prev


def _path_to(prev, s):
    steps = []
    while prev.get(s):
        step = prev[s]
        steps.append(step)
        s = step[0]
    return steps[::-1]


def candidate_paths(graph, max_len):
    """Two families, deliberately.

    1. the shortest path to every state -- guarantees reachability is on the table at all.
    2. for every RARE-output edge, the shortest path to its source PLUS that edge, so the
       seed ENDS on the informative transition.  That is exactly the shape MODE_PREFIX_TARGET
       wants: immutable prefix, mutable last message, and the interesting reply is the thing
       being mutated against.
    """
    start = initial_state(graph)
    prev = _bfs_tree(graph, start)
    freq = collections.Counter(o for _, _, _, _, o in model_edges(graph))

    cands, seen = [], set()

    def add(p):
        if not p or len(p) > max_len:
            return
        k = tuple((a, b, c, d) for a, b, c, d in p)
        if k not in seen:
            seen.add(k)
            cands.append(p)

    for s in prev:
        add(_path_to(prev, s))

    # EVERY DISTINCT OUTPUT needs at least one candidate that traverses it, not just the
    # rare ones.  The shortest-path family only ever walks BFS-TREE edges, and an output can
    # sit exclusively on non-tree edges however common it is -- SecurityModeFailure appears
    # on 260 edges in the reference model and was still unreachable by any candidate until
    # this loop existed, which capped output cover at 88%.  Rarity decides HOW MANY
    # candidates an output gets, never WHETHER it gets one.
    by_output = collections.defaultdict(list)
    by_input = collections.defaultdict(list)
    for u, v, key, i, o in model_edges(graph):
        if u in prev:
            by_output[o].append((u, v, i, o))
            by_input[i].append((u, v, i, o))
    for o, es in by_output.items():
        quota = 8 if freq[o] <= RARE_MAX_EDGES else 3
        # shortest prefix first: a cheaper seed covering the same reply is strictly better
        for (u, v, i, oo) in sorted(es, key=lambda e: len(_path_to(prev, e[0])))[:quota]:
            add(_path_to(prev, u) + [(u, i, oo, v)])

    # ... and the same for every INPUT symbol.  A message type that never appears in the
    # corpus is a decoder the fuzzer never calls, so it cannot find a bug in it however long
    # it runs -- the mutator edits fields inside whatever message the seed already carries,
    # it does not synthesise a message type from nothing.  This is the input-side twin of the
    # output loop above and is what makes alphabet cover a first-class goal rather than the
    # afterthought ensure_alphabet_coverage() bolted on at the end.
    for i, es in by_input.items():
        for (u, v, ii, oo) in sorted(es, key=lambda e: len(_path_to(prev, e[0])))[:2]:
            add(_path_to(prev, u) + [(u, ii, oo, v)])
    return cands


def _targets(path, base=None):
    """What a path is WORTH: states visited, replies elicited, message types sent."""
    t = set()
    for (u, i, o, v) in path:
        t.add(("S", v))
        t.add(("O", o))
        t.add(("I", base.get(i, i) if base else i))
    return t


def select_cover_seeds(graph, max_len=10, target_output=0.95, target_state=0.95,
                       target_input=1.0, max_seeds=1000, alpha=0.5, log=print):
    """Greedy max-coverage selection.  Returns (label_paths, stats).

    Repeatedly take the candidate maximising  |new targets| / len^alpha, weighting output
    targets by 1/freq so a rare reply outranks yet another EPSILON, and stop once BOTH
    targets are met (or nothing adds anything, or max_seeds).

    Subsumption is free: once a long path is taken every path contained in it scores 0 and
    is never emitted.  That is the fix for the 22% of shipped seeds that are strictly
    contained in another.
    """
    edges = model_edges(graph)
    all_states = {v for _, v, _, _, _ in edges} | {u for u, _, _, _, _ in edges}
    all_outputs = {o for _, _, _, _, o in edges}
    all_inputs = {i for _, _, _, i, _ in edges}
    base = input_base_map(all_inputs)
    all_bases = set(base.values())
    freq = collections.Counter(o for _, _, _, _, o in edges)

    cands = candidate_paths(graph, max_len)
    log("[cover] %d candidate paths over %d states / %d outputs / %d input types "
        "(%d symbols collapsed by security-header variant)"
        % (len(cands), len(all_states), len(all_outputs), len(all_bases), len(all_inputs)))

    def weight(t):
        kind, val = t
        if kind == "S":
            return 1.0
        if kind == "I":
            # A message type nobody sends is a decoder nobody calls.  Weighted above a
            # state and above an ordinary reply because it gates whole regions of CODE,
            # which is where bugs are, rather than a region of the learner's model.
            return 4.0
        w = 1.0 + 1.0 / float(freq.get(val, 1))          # rare replies are worth more
        if GATE_OUTPUT_SUBSTR in val:
            w *= 5.0                                     # the post-security gate
        return w

    covered, chosen = set(), []
    while cands and len(chosen) < max_seeds:
        best, best_gain = None, 0.0
        for p in cands:
            new = _targets(p, base) - covered
            if not new:
                continue
            gain = sum(weight(t) for t in new) / (len(p) ** alpha)
            if gain > best_gain:
                best_gain, best = gain, p
        if best is None:
            log("[cover] no candidate adds anything -- stopping at %d seeds" % len(chosen))
            break
        chosen.append(best)
        covered |= _targets(best, base)
        cands.remove(best)

        s_cov = len({v for k, v in covered if k == "S"}) / max(1, len(all_states))
        o_cov = len({v for k, v in covered if k == "O"}) / max(1, len(all_outputs))
        i_cov = len({v for k, v in covered if k == "I"}) / max(1, len(all_bases))
        # REPLIES and INPUT TYPES are the hard requirements; states are not a stopping
        # criterion (target_state defaults to 0).  States still count toward `gain`, so
        # between two candidates that add the same replies the one visiting more new states
        # wins -- maximised along the way, never the reason a seed exists.  A state is the
        # learner's inference about where the UE is; a reply is behaviour actually observed
        # and an input type is a decoder actually called.
        if s_cov >= target_state and o_cov >= target_output and i_cov >= target_input:
            log("[cover] targets met at %d seeds" % len(chosen))
            break

    s_set = {v for k, v in covered if k == "S"}
    o_set = {v for k, v in covered if k == "O"}
    i_set = {v for k, v in covered if k == "I"}
    sent = {i for p in chosen for (_, i, _, _) in p}
    stats = {
        "seeds": len(chosen),
        "states": len(s_set), "states_total": len(all_states),
        "outputs": len(o_set), "outputs_total": len(all_outputs),
        "input_types": len(i_set), "input_types_total": len(all_bases),
        "input_symbols": len(sent), "input_symbols_total": len(all_inputs),
        "missing_outputs": sorted(all_outputs - o_set),
        "missing_input_types": sorted(all_bases - i_set),
        "gate_seeds": sum(1 for p in chosen
                          if any(GATE_OUTPUT_SUBSTR in o for (_, _, o, _) in p)),
        "avg_len": (sum(len(p) for p in chosen) / len(chosen)) if chosen else 0,
    }
    # Reported at GENERATION time on purpose: a corpus covering 58% must never again be
    # indistinguishable from one covering everything.
    log("[cover] %d seeds: states %d/%d (%.0f%%), outputs %d/%d (%.0f%%), "
        "input types %d/%d (%.0f%%) [%d/%d raw symbols], post-security seeds %d, avg len %.1f"
        % (stats["seeds"], stats["states"], stats["states_total"],
           100.0 * stats["states"] / max(1, stats["states_total"]),
           stats["outputs"], stats["outputs_total"],
           100.0 * stats["outputs"] / max(1, stats["outputs_total"]),
           stats["input_types"], stats["input_types_total"],
           100.0 * stats["input_types"] / max(1, stats["input_types_total"]),
           stats["input_symbols"], stats["input_symbols_total"],
           stats["gate_seeds"], stats["avg_len"]))
    if stats["missing_outputs"]:
        log("[cover] %d outputs unreachable within max_len=%d, e.g. %s"
            % (len(stats["missing_outputs"]), max_len,
               "; ".join(m[:60] for m in stats["missing_outputs"][:3])))
    if stats["missing_input_types"]:
        # Named in full, never summarised: an unsent message type is an untested decoder,
        # and which one it is decides whether that matters.
        log("[cover] MESSAGE TYPES NEVER SENT (%d): %s"
            % (len(stats["missing_input_types"]), ", ".join(stats["missing_input_types"])))

    # NOT topped up with symbols the reduced graph cannot reach.  RRC-SIB1 and RRC-Setup
    # appear in the raw model only as SELF-LOOPS at the initial state with an EPSILON reply,
    # i.e. the learner tried them and observed no state change and no answer -- they are not
    # reachable transitions of the learned machine, and the broadcast/connection-setup
    # surfaces they front are exercised by their own separate harness rather than from here.
    # Appending them off-model would spend a message slot in a seed on something the driver
    # sends after the fork point, where it means nothing.  So input cover is measured against
    # what the model can actually reach, and the gap is reported rather than papered over.
    label_paths = [[i for (_, i, _, _) in p] for p in chosen]

    return label_paths, stats
