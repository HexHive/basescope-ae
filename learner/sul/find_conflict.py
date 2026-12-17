#!/usr/bin/env python3
"""Find the prefix CONFLICT in a SUL query dump (the cause of the learner's
net.automatalib.incremental.ConflictException).

The SUL writes JSONL {"w": [inputs...], "o": [outputs...]} per query when
RALPH_SUL_DUMP=<file> is set.  In a deterministic Mealy machine every word's output
on a shared prefix must agree: if word A=[x,y] and word B=[x,z] disagree on the output
of the shared prefix [x], that's the non-determinism the learner chokes on.

  find_conflict.py <dump.jsonl>        # report every conflicting prefix + both words
  find_conflict.py <dump.jsonl> --first # stop at the first (chronological) conflict
"""
import json
import sys


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: find_conflict.py <dump.jsonl> [--first]")
    path = sys.argv[1]
    first_only = "--first" in sys.argv[2:]

    seen = {}          # prefix tuple -> (output-prefix tuple, source word)
    n = conflicts = 0
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            w, o = rec["w"], rec["o"]
            n += 1
            if len(o) != len(w):
                # padded/errored word (STOP_PAD): outputs still align per position
                o = o + [None] * (len(w) - len(o))
            for k in range(1, len(w) + 1):
                p = tuple(w[:k])
                op = tuple(o[:k])
                prev = seen.get(p)
                if prev is None:
                    seen[p] = (op, w)
                elif prev[0] != op:
                    conflicts += 1
                    # pinpoint the exact symbol position that diverged
                    div = next((i for i in range(k) if prev[0][i] != op[i]), k - 1)
                    print("CONFLICT #%d at input position %d" % (conflicts, div))
                    print("  shared prefix : %s" % list(p[:div + 1]))
                    print("  output A      : %r   (word %s)" % (prev[0][div], prev[1]))
                    print("  output B      : %r   (word %s)" % (op[div], w))
                    print()
                    if first_only:
                        print("scanned %d records; stopping at first conflict." % n)
                        return
                    break
    print("scanned %d records, %d distinct prefixes, %d conflict(s)."
          % (n, len(seen), conflicts))
    if conflicts == 0:
        print("NO conflict in the dump -> the non-determinism is intermittent "
              "(re-run the same word twice) or lives outside these records.")


if __name__ == "__main__":
    main()
