import json
from os import path
import random
from typing import List, Tuple
import networkx as nx
import subprocess
from pathlib import Path
import argparse
import numpy as np

from seed_select import select_cover_seeds

SEED = 0x1337

# (Manually) Extracted from the 3GPP security requirements
# where we suspect/expect state changes
# SecurityModeCommand - create a security context
# Authentication - authenticate a UE and get authenticated (mutual)
# RegistrationAccept - register a UE to a network
# RegistrationReject - reject a UE registration
SECURITY_RELEVANT_MSG_SUBSTRINGS = [
    "SecurityModeCommand",
    "MM-Authentication",
    "RegistrationAccept",
    "RegistrationReject",
]

# Assign weights to the security critical inputs
# This is chosen relative to the number of extracted security requirements, but
# is tunable
SECURITY_RELEVANT_MESSAGES_WEIGHTS = [
    (8, "SecurityModeCommand"),
    (6, "Authentication"),
    (4, "RegistrationAccept"),
    (2, "RegistrationReject"),
]

def import_dot_file(file_path):
    return nx.drawing.nx_pydot.read_dot(file_path)


def get_alphabets(graph):
    input_alph = set()
    output_alph = set()

    for edge in graph.edges(data=True):
        label = edge[2].get("label", "").replace('"', "")

        # Otherwise we miss the `__start`
        if label.find("/") != -1:
            io = label.split("/")
            input = io[0].strip()
            output = io[1].strip()

            input_alph.add(input)
            output_alph.add(output)

    return input_alph, output_alph


def get_matching_input_symbols(input_alph, relevant_substrings):
    return [
        el
        for el in input_alph
        if any(substring in el for substring in relevant_substrings)
    ]


# Get a path to all nodes matching the length constraints
# Minimum and maximum omit that we fuzz too many times similar traces
def connect_all_nodes(graph, L_min: int, L_max: int):

    # Get the initial state to build traces from
    initial_state = list(graph.successors("__start0"))[0]

    paths = []

    # Sort nodes for deterministic order
    for node in sorted(graph.nodes()):
        if node == initial_state or node == "__start0":
            continue

        # Get the shortest path to the node (dijkstra)
        path = nx.shortest_path(graph, source=initial_state, target=node)

        if len(path) < L_min:
            continue

        if len(path) > L_max:
            continue

        # Store the path as edges
        path_edges = []
        for i in range(len(path) - 1):
            u = path[i]
            v = path[i + 1]

            edge = graph.get_edge_data(u, v)
            # Get the key of the edge - sort keys for deterministic order
            key = sorted(edge.keys())[0]
            path_edges.append((u, v, key))

        paths.append(tuple(path_edges))

    # Now we have a list of paths that we can use to generate the corpus
    # Write the paths to files connect_seed_0.txt, connect_seed_1.txt, ...

    # Now we move on a symbol level
    label_paths = []

    for path in paths:
        # Get the input sequence
        in_labels = []

        for edge in path:
            in_label = (
                graph[edge[0]][edge[1]][edge[2]]["label"]
                .replace('"', "")
                .split("/")[0]
                .strip()
            )
            in_labels.append(in_label)

        # Store the path in labels only
        label_paths.append(in_labels)

    return label_paths


# Generate a single random walk from the source using current transition probabilities
# Does not reset the weights, so we have to do it afterward
def random_walk(graph, source, L_min: int, L_max: int):
    walk = []
    current = source

    # pick a random length between L_min and L_max
    PICKED_LEN = random.randint(L_min, L_max)

    while len(walk) < PICKED_LEN:

        # Try to get the next node based on the current
        neighs = sorted(list(graph.neighbors(current)))  # Sort for deterministic order
        # No neighbors, we reached a dead end
        if not neighs:
            break

        # Create outgoing edges manually to retain the indices on multi-edges
        outgoing_edges = []
        outgoing_edges_prob = []
        outgoing_edges_ind = []
        i = 0
        for neigh in neighs:
            # Sort edge keys for deterministic order
            edge_list = sorted(graph[current][neigh].items())
            for key, edge in edge_list:
                outgoing_edges.append((current, neigh, key))
                outgoing_edges_prob.append(edge.get("weight"))
                outgoing_edges_ind.append(i)
                i += 1

        # Get the edges from the current node
        # print("Outgoing edges: ", outgoing_edges)
        # print("Outgoing edges prob: ", outgoing_edges_prob)
        # print("Outgoing edges ind: ", outgoing_edges_ind)

        # Get the next node, by picking an edge based on the weights
        next_edge_ind = np.random.choice(outgoing_edges_ind, p=outgoing_edges_prob)

        # Get node from edge index
        # print("Next edge:", outgoing_edges[next_edge_ind])

        # Next edge is a tuple (u, v, key)
        next_edge = outgoing_edges[next_edge_ind]
        next_node = next_edge[1]

        # Add the node to the walk
        walk.append(next_edge)

        # Update the current node
        current = next_node

    if len(walk) < L_min:
        return []

    return walk


def decay_weights(graph, decay_rate: float, edge_path: List[str]):
    for i in range(len(edge_path)):

        u, v, multi_ind = edge_path[i]

        # Decay the weight but keep the total sum of the weights 1
        # Get the edge and update the weight
        edge = graph.get_edge_data(edge_path[i][0], edge_path[i][1])
        if edge:
            edge[multi_ind]["weight"] *= decay_rate
        else:
            print("Edge not found: ", u, v)
            exit()

        total = 0
        # Sum the weights from the current node
        for edge in graph.out_edges(u, data=True):
            total += edge[2].get("weight")

        # Normalize the weights from the current node
        for edge in graph.out_edges(u, data=True):
            edge[2]["weight"] /= total

    return graph


# Get also some feedback from the fuzzer, in terms of coverage:
# - coverage of the model: how many states are visited
# - coverage of the alphabet: how many distinct output symbols are generated
# - coverage of code paths in the model: how many different paths are taken
def build_fuzzing_corpus(
    reduced_graph,
    min_length: int,
    max_length: int,
    inject_critical_inputs: bool,
    inject_min_syms: int,
    inject_max_syms: int,
    security_weights: dict,
    N: int,
    decay_rate: float,
    output_dir: str,
    input_alph: list
):
    # Debug: write the intermediary graphs to disk
    debug_graph_dir = Path(output_dir / "graph" / "3_intermediate_graph")
    debug_graph_dir.mkdir(parents=True, exist_ok=True)

    # Store the paths
    paths = set()

    # -- 1. Get the initial state to build traces from --
    initial_state = sorted(list(reduced_graph.successors("__start0")))[0]  # Sort for deterministic order

    # -- 2. Get N paths --
    while len(paths) < N:
        # 1. Get the path from our graph
        path = random_walk(reduced_graph, initial_state, min_length, max_length)
        if path:
            paths.add(tuple(path))
        else:
            continue

        # 2. Decay the weights
        decay_weights(reduced_graph, decay_rate, path)

        # (debug) store the graph after decaying the weights
        store_graph(
            reduced_graph, debug_graph_dir / f"weight_decay_{len(paths) - 1}.dot"
        )

    # -- 3. Get the labels from the paths --
    # Now we move on a symbol level
    label_paths = []

    # Convert set to sorted list for deterministic order
    for path in sorted(paths):
        # Get the input sequence
        in_labels = []

        for edge in path:
            in_label = (
                reduced_graph[edge[0]][edge[1]][edge[2]]["label"]
                .replace('"', "")
                .split("/")[0]
                .strip()
            )
            in_labels.append(in_label)

        # Store the path in labels only
        label_paths.append(in_labels)

    # -- 4. Inject more security critical inputs --
    # However, try to skew to the end of the path
    if inject_critical_inputs:
        for path in label_paths:
            inject_syms = random.randint(inject_min_syms, inject_max_syms)
            for i in range(inject_syms):
                # Pick a random index in the path
                inj_sym_ind = np.random.choice(
                    range(len(path)),
                    p=np.linspace(0.1, 0.9, len(path))
                    / np.sum(np.linspace(0.1, 0.9, len(path))),
                )

                # Pick a random security critical input
                sec, probs = zip(*security_weights)

                inj_sym = np.random.choice(sec, p=probs)

                # Inject the symbol
                path.insert(inj_sym_ind, inj_sym)

    # -- 6. Ensure alphabet is covered by fuzzer
    label_paths = ensure_alphabet_coverage(label_paths, input_alph, max_length)

    # -- 5. Store the paths in our corpus directory --
    store_all_paths(label_paths, output_dir, "s_edge_cov_")

def ensure_alphabet_coverage(paths, input_alph, max_length):
    # Get the alphabet so far
    present = set(str(sym) for path in paths for sym in path)
    alphabet_set = set(input_alph)

    missing = sorted(list(alphabet_set - present))

    print(f"Alphabet used so far: {sorted(list(present))} ({len(present)})")
    print(f"Missing: {missing} ({len(missing)})")

    if not missing:
        # NOT a bare `return`.  The caller does `label_paths = ensure_alphabet_coverage(...)`,
        # so returning None turned the entire corpus into None whenever the alphabet happened
        # to be fully covered -- a landmine that only fires in the GOOD case.
        return paths

    # Check that we dont make the seeds too large
    def candidates_with_space():
        return [(p, max_length - len(p)) for p in sorted(paths) if len(p) < max_length]

    # Insert missing symbols into existing paths
    # Prefer inserting near the end to increase chance of reaching deeper states
    while missing:
        cands = sorted(candidates_with_space())
        if not cands:
            break  # no room left in any path; stop

        # pick a candidate, prefer larger free space (weighted)
        total_space = sum(space for _, space in cands)
        # print(f"total_space={total_space} missing={len(missing)}")

        weights = [space / total_space for _, space in cands]
        chosen_path, free_slots = random.choices(cands, weights=weights, k=1)[0]

        # decide how many missing symbols to insert here (1..free_slots)
        k = min(free_slots, max(1, int(random.random() * free_slots)))
        # take up to k symbols from missing
        to_insert = [missing.pop(0) for _ in range(min(k, len(missing)))]

        # insert them one by one skewed toward the end (higher index weight)
        for sym in to_insert:
            idx = random.choices(range(len(chosen_path) + 1),
                                 weights=[i + 1 for i in range(len(chosen_path) + 1)],
                                 k=1)[0]
            chosen_path.insert(idx, sym)

    if missing:
        print(f"[LIM] Alphabet not yet empty. missing={missing} ({len(missing)})")
    else:
        print(f"[OK!] Alphabet used up!")

    return paths



# Assign weights to security critical inputs
# weight is an integer where default is 1
# i.e. security is at least twice as important as the other inputs
def weight_security_critical_inputs(
    graph: nx.DiGraph, security_critical_inputs: List[Tuple[str, int]]
):

    # Make a set of the security critical inputs
    # First tuple element is the input, second is the weight
    sec_critical_inputs_dict = {}
    for el, weight in security_critical_inputs:
        sec_critical_inputs_dict[el] = weight

    # Sort nodes for deterministic order
    for node in sorted(graph.nodes()):
        total_weight = 0
        edge_updates = []

        # Sort neighbors for deterministic order
        for neighbor in sorted(graph.neighbors(node)):
            multi_edge = graph.get_edge_data(node, neighbor)

            # Handle multi-edges
            if isinstance(multi_edge, dict):
                # Sort keys for deterministic order
                for key, edge in sorted(multi_edge.items()):
                    label = edge.get("label", "").replace('"', "")

                    if "/" in label:
                        input_label = label.split("/")[0]

                        weight = sec_critical_inputs_dict.get(input_label, 1)

                        edge_updates.append((node, neighbor, key, weight))
                        total_weight += weight

        # Normalize weights
        if total_weight > 0:
            for u, v, key, weight in edge_updates:
                graph[u][v][key]["weight"] = weight / total_weight
        else:
            for u, v, key, weight in edge_updates:
                graph[u][v][key]["weight"] = 0

    # print("Graph updated with security critical inputs.")
    # print(graph.edges(data=True))
    return graph


# This is a DFS approach, so it's easy to implement
# We want to not remove the entire cycle but the last edge that closes the cycle
def remove_cycles(graph, cycle_length):

    def dfs(node, path, visited, stack):
        visited.add(node)
        path.append(node)
        stack.add(node)

        # Copy since networkx does not like us removing edges while iterating
        # Sort neighbors for deterministic order
        neighbors = sorted(list(graph.neighbors(node)))

        # Explore neighbors
        for neighbor in neighbors:
            if neighbor not in visited:
                dfs(neighbor, path, visited, stack)
            elif neighbor in stack:
                cycle_start_index = path.index(neighbor)
                cycle_path = path[cycle_start_index:] + [neighbor]

                # Cycle detected and its len is smaller than the threshold
                if len(path) - path.index(neighbor) <= cycle_length:
                    remove_last_edge_in_cycle(cycle_path, neighbor)

        # Backtrack
        path.pop()
        stack.remove(node)

    def remove_last_edge_in_cycle(path, cycle_start_node):
        # The last edge in the cycle closes the cycle between `path[-1]` and `cycle_start_node`
        while graph.has_edge(path[-2], cycle_start_node):
            print("Removing edge: ", path[-2], cycle_start_node)
            graph.remove_edge(path[-2], cycle_start_node)

    # Sort nodes for deterministic order
    for node in sorted(graph.nodes()):
        visited = set()
        stack = set()  # Don't care about the order
        dfs(node, [], visited, stack)

    return graph

def remove_retained_inputs(graph, retained_inputs):

    edges_to_remove = []

    # Sort edges for deterministic order
    for u, v, key, data in sorted(graph.edges(keys=True, data=True)):
        label = data.get("label", "").replace('"', "")

        # Otherwise we miss the `__start`
        if label.find("/") != -1:
            io = label.split("/")
            input = io[0].strip()
            output = io[1].strip()

            for ret in retained_inputs:
                if ret in input:
                    print(f"Pruning edge {(u,v, key)}")
                    edges_to_remove.append((u, v, key))

    for u, v, key in edges_to_remove:
        graph.remove_edge(u, v, key)

    return graph



def compute_weights_for_security_critical_inputs(
    relevant_inputs: List[str], relevant_weights
):
    weighted_list = []
    # Sort for deterministic order
    for el in sorted(relevant_inputs):
        for weight, substring in relevant_weights:
            if substring in el:
                weighted_list.append((el, weight))

    # Normalize the weights
    total = sum([el[1] for el in weighted_list])

    return [(el[0], el[1] / total) for el in weighted_list]


def store_graph(graph, file_path):
    # print the weighted graph (with weights on the edges)
    # Copy the graph and store it
    weight_graph = graph.copy()

    for edge in weight_graph.edges(data=True):
        label = edge[2].get("label", "").replace('"', "")
        edge[2]["label"] = f"{label} / {edge[2].get('weight', 1)}"

    nx.drawing.nx_pydot.write_dot(weight_graph, file_path)

    # For large graphs, this is too slow, so we omit it
    # subprocess.run(["dot", "-Tsvg", file_path, "-o", file_path.with_suffix(".svg")])


def store_alphabet(alph: List, file: str):
    with open(file, "w") as f:
        # Sort for deterministic order
        for item in sorted(alph):
            f.write(f"{item}\n")


def store_all_paths(paths: List, output_dir, prefix):
    seeds_dir = Path(output_dir)

    # Store the paths in our corpus directory
    for i, path in enumerate(paths):
        seed_path = seeds_dir / f"{prefix}{i:04d}.txt"
        with seed_path.open("w") as seed_file:
            json.dump(path, seed_file)


def main(input_path, output_path, max_cycles, retain_inputs, N, max_seed_len,
         cover_target=1.0, cover_state_target=0.0, cover_input_target=1.0, cover_max_seeds=1000,
         legacy_corpus=False):
    # Read the dot file
    graph = import_dot_file(input_path)

    # Intermezzo -- Store alphabets for reference
    input_alph, output_alph = get_alphabets(graph)
    store_alphabet(input_alph, output_path / "alph" / "alph_input.txt")
    store_alphabet(output_alph, output_path / "alph" / "alph_output.txt")
    # ----

    # SNAPSHOT FIRST.  remove_cycles() edits the graph IN PLACE and returns the same object,
    # so `graph` is not the raw model after this line -- passing it to the cover selector
    # silently handed it the reduced one and capped reply cover at 82/85.
    raw_graph = graph.copy()

    # Remove all self loops and short loops that pollute fuzzing
    loopless_graph = remove_cycles(graph, max_cycles)
    # Store the graph in a new dot file and display it
    store_graph(loopless_graph, output_path / "graph" / "0_cycles_removed.dot")

    # Remove retained symbols, if necessary
    if retain_inputs:
        retained_symbols = get_matching_input_symbols(input_alph, retain_inputs)
        store_alphabet(retained_symbols, output_path / "alph" / "alph_retain.txt")

        # Remove edges with retained input symbols
        clear_graph = remove_retained_inputs(loopless_graph, retained_symbols)
        store_graph(clear_graph, output_path / "graph" / "2_0_retained_removed.dot")
    else:
        clear_graph = loopless_graph

    # --- COVERAGE-DRIVEN CORPUS (default) ------------------------------------------
    # Selected to cover the model's OBSERVED BEHAVIOUR -- the replies -- rather than to
    # touch every state once.  See seed_select.py for why outputs are the target and
    # states the by-product.  Emitted as s_cover_*.
    if cover_target > 0:
        # The RAW graph, not the cycle-reduced one.  remove_cycles() strips cycles up to
        # max_cycles so the weight-decayed RANDOM WALKS cannot spin; coverage-driven
        # selection has no such problem, and on this model three replies exist on no edge
        # BUT a cycle edge -- reducing first put a hard ceiling of 82/85 on reply cover.
        # seed_select ignores self-loops itself, which is the part that actually needed
        # removing.
        cover_src = clear_graph if retain_inputs else raw_graph
        cover_paths, cover_stats = select_cover_seeds(
            cover_src, max_len=max_seed_len,
            target_output=cover_target, target_state=cover_state_target, target_input=cover_input_target,
            max_seeds=cover_max_seeds)
        store_all_paths(cover_paths, output_path, "s_cover_")
        with (output_path / "alph" / "cover_report.json").open("w") as fh:
            json.dump(cover_stats, fh, indent=2)

    # --- LEGACY CORPORA ------------------------------------------------------------
    # Kept so an old corpus stays reproducible for an A/B, but OFF by default: measured on
    # the QUECTEL model these two together reach 58% of states and 22% of distinct replies,
    # and 22% of their seeds are strictly contained in another seed.
    if not legacy_corpus:
        print("[INFO] legacy s_state_cov_/s_edge_cov_ corpora skipped (--legacy-corpus to emit)")
        return

    # First paths that we will definitely include
    paths = connect_all_nodes(clear_graph, 1, 10)

    # Limit: use the first 50 seeds (upper bound)
    paths = paths[:50]

    store_all_paths(paths, output_path, "s_state_cov_")

    # Security-Informed Seed Refinement
    security_crit_inputs = get_matching_input_symbols(
        input_alph, SECURITY_RELEVANT_MSG_SUBSTRINGS
    )
    store_alphabet(
        security_crit_inputs, output_path / "alph" / "alph_critical_input.txt"
    )
    # Intermezzo end

    # Assign weights to the security critical inputs
    weighted_list = compute_weights_for_security_critical_inputs(
        security_crit_inputs, SECURITY_RELEVANT_MESSAGES_WEIGHTS
    )

    # create a weighted graph based on the security critical inputs
    weighted_sec_graph = weight_security_critical_inputs(clear_graph, weighted_list)
    store_graph(
        weighted_sec_graph, output_path / "graph" / "2_1_security_critical_weighted.dot"
    )

    # More involved seed generation, that includes security critical inputs
    build_fuzzing_corpus(weighted_sec_graph, 2, max_seed_len, True, 0, 1, weighted_list, N, 0.7, output_path, input_alph)


if __name__ == "__main__":

    parser = argparse.ArgumentParser(description="Trace Seed Generator")
    parser.add_argument("--input", type=str, required=True, help="Input DOT file")
    parser.add_argument(
        "--output",
        type=str,
        required=True,
        help="Output directory for seeds and coverage",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable debug mode to output intermediate DOT files",
    )
    parser.add_argument(
        "--max-cycles",
        type=int,
        required=False,
        help="Remove Cycles of given Length",
        default=3,
    )
    def parse_comma_separated_list(value):
        if value:
            return [item.strip() for item in value.split(',')]
        return []

    parser.add_argument(
        "--retain",
        type=parse_comma_separated_list,
        required=False,
        help="Comma-separated list of symbols to retain",
        default=[]
    )
    parser.add_argument(
        "--edge-cov-seeds",
        type=int,
        required=False,
        help="Comma-separated list of symbols to retain",
        default=50
    )
    parser.add_argument(
        "--max-seed-len",
        type=int,
        required=False,
        default=10
    )
    # Coverage-driven selection.  The corpus grows until it covers this fraction of the
    # model's DISTINCT REPLIES -- seeds are cheap (a one-off calibration cost) against a
    # 24 h campaign, and an unexercised reply is a behaviour the fuzzer can never reach,
    # because mutation edits fields within a message and cannot invent a sequence.
    # The order, by priority: every REPLY (the behaviour the fuzzer is there to
    # perturb), every INPUT TYPE (each is a decoder that otherwise never runs), and states
    # last at 90% -- states are the learner's inference, saturate cheaply, and the last few
    # percent cost seeds that buy nothing the first two axes have not already bought.
    parser.add_argument("--cover-target", type=float, default=1.0,
                        help="fraction of DISTINCT OUTPUTS to cover (0 disables)")
    parser.add_argument("--cover-state-target", type=float, default=0.0,
                        help="MINIMUM state fraction before stopping; 0 = states never hold "
                             "the corpus open.  States are still maximised on the way, they "
                             "just do not buy a seed of their own")
    parser.add_argument("--cover-input-target", type=float, default=1.0,
                        help="fraction of INPUT MESSAGE TYPES to cover; 1.0 = every type, "
                             "counting security-header variants as one type")
    parser.add_argument("--cover-max-seeds", type=int, default=1000,
                        help="hard cap on emitted seeds")
    parser.add_argument("--legacy-corpus", action="store_true",
                        help="also emit the old s_state_cov_/s_edge_cov_ families")
    args = parser.parse_args()

    DOT_PATH = Path(args.input)
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)
    Path(output_dir / "graph").mkdir(parents=True, exist_ok=True)
    Path(output_dir / "alph").mkdir(parents=True, exist_ok=True)

    # Set a reproducible seed
    np.random.seed(SEED)
    random.seed(SEED)

    print(f"[INFO] Removing max cycles of {args.max_cycles}")
    print(f"[INFO] Input Model File: {DOT_PATH}")
    print(f"[INFO] Output Directory: {output_dir}")

    main(DOT_PATH, output_dir, args.max_cycles, args.retain, args.edge_cov_seeds,
         args.max_seed_len, cover_target=args.cover_target,
         cover_state_target=args.cover_state_target, cover_input_target=args.cover_input_target,
         cover_max_seeds=args.cover_max_seeds, legacy_corpus=args.legacy_corpus)
