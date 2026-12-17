package qemulearner;

import de.learnlib.oracle.MembershipOracle.MealyMembershipOracle;
import de.learnlib.query.DefaultQuery;
import de.learnlib.query.Query;
import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import net.automatalib.alphabet.Alphabet;
import net.automatalib.incremental.ConflictException;
import net.automatalib.incremental.mealy.tree.IncrementalMealyTreeBuilder;
import net.automatalib.word.Word;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Persistent replay cache for resume.  Wraps the real SUL and, on top of it, a prefix-closed
 * tree pre-loaded from the query dump (cache.jsonl, one {@code {"w":[...],"o":[...]}} record per
 * line -- exactly what the Python SUL writes via RALPH_SUL_DUMP).  A query whose input (or any
 * prefix of it) is already in the dump is answered from the tree with NO SUL call; only genuine
 * misses go to the SUL, and their answers are folded back into the tree.
 *
 * This is what makes learning resumable WITHOUT serializing any learner's internal state: a fresh
 * learner re-issues its (deterministic) query sequence, every historical query is served instantly
 * from the tree, and the SUL is touched only where the dump was truncated (conflict recovery) or
 * where the learner explores genuinely new words.  It is therefore learner-agnostic -- it resumes
 * TTT, L*, KV, DHC and L# alike, including the ones that cannot suspend/resume, and even lets you
 * resume one learner's dump with a different learner (the dump is just input->output).
 *
 * Concurrency: the tree (lookup/insert) is guarded by a lock, but the SUL fan-out for misses is
 * forwarded as ONE batch to the delegate's processQueries() OUTSIDE the lock, so the worker-pool
 * parallelism (TTT batches, batched W-method EQ, L#'s pooled adaptive oracle) is preserved.
 */
public class ReplayOracle implements MealyMembershipOracle<String, String> {

    private static final Logger LOGGER = LoggerFactory.getLogger(ReplayOracle.class);

    private final IncrementalMealyTreeBuilder<String, String> tree;
    private final Object treeLock = new Object();
    private final MealyMembershipOracle<String, String> delegate;

    private long loaded;
    private long skippedOnLoad;
    private long hits;
    private long misses;

    ReplayOracle(String cachePath, Alphabet<String> alphabet,
            MealyMembershipOracle<String, String> delegate) throws IOException {
        this.tree = new IncrementalMealyTreeBuilder<>(alphabet);
        this.delegate = delegate;
        load(cachePath);
        LOGGER.info("[resume] replay cache loaded from {}: {} records ({} skipped on load)",
                cachePath, loaded, skippedOnLoad);
        System.out.println("[resume] replay cache: " + loaded + " records loaded, "
                + skippedOnLoad + " skipped (conflicting/malformed)");
    }

    long getLoaded() {
        return loaded;
    }

    long getHits() {
        return hits;
    }

    long getMisses() {
        return misses;
    }

    // ---- load the dump into the prefix-closed tree ----------------------------------------- //
    private void load(String path) throws IOException {
        try (BufferedReader br = Files.newBufferedReader(Paths.get(path), StandardCharsets.UTF_8)) {
            String line;
            while ((line = br.readLine()) != null) {
                if (line.isBlank()) {
                    continue;
                }
                List<String> w;
                List<String> o;
                try {
                    String[][] rec = JsonLite.parseWO(line);
                    w = List.of(rec[0]);
                    o = List.of(rec[1]);
                } catch (RuntimeException e) {
                    skippedOnLoad++;
                    continue;   // malformed line -> ignore, don't abort the whole resume
                }
                // The SUL pads the output word to len(input) before dumping, so lengths match;
                // a record where they don't is corrupt -> skip it rather than poison the tree.
                if (o.size() != w.size()) {
                    skippedOnLoad++;
                    continue;
                }
                try {
                    tree.insert(Word.fromList(w), Word.fromList(o));
                    loaded++;
                } catch (ConflictException e) {
                    // The Python SUL heals conflicts (drops the poisoned tail) BEFORE we get here,
                    // so this should not fire; if it still does, drop just the offending record
                    // rather than crash the resume -- the learner will re-drive it fresh.
                    skippedOnLoad++;
                }
            }
        }
    }

    // ---- membership queries: hits from the tree, misses batched to the SUL ----------------- //
    @Override
    public void processQueries(Collection<? extends Query<String, Word<String>>> queries) {
        // Partition into tree hits (answered now) and misses (one batched SUL call).  Misses are
        // de-duplicated by full input word so an identical word asked twice in a batch forks once.
        List<Query<String, Word<String>>> missQueries = new ArrayList<>();
        Map<List<String>, DefaultQuery<String, Word<String>>> missWords = new LinkedHashMap<>();

        for (Query<String, Word<String>> q : queries) {
            Word<String> input = q.getInput();
            List<String> outList = new ArrayList<>(input.length());
            boolean known;
            synchronized (treeLock) {
                known = tree.lookup(input, outList);
            }
            if (known) {
                hits++;
                Word<String> full = Word.fromList(outList);
                q.answer(full.suffix(q.getSuffix().length()));
            } else {
                misses++;
                missQueries.add(q);
                // prefix=epsilon, suffix=input -> getOutput() will be the FULL output word,
                // which is what we need to fold back into the tree.
                missWords.computeIfAbsent(input.asList(),
                        k -> new DefaultQuery<>(Word.epsilon(), input));
            }
        }

        if (missQueries.isEmpty()) {
            return;
        }

        // Fan the miss words out to the SUL in ONE batch (parallel across the worker pool).
        List<DefaultQuery<String, Word<String>>> wordQs = new ArrayList<>(missWords.values());
        delegate.processQueries(wordQs);

        // Fold the fresh answers back into the tree (defensively skipping any that now conflict).
        synchronized (treeLock) {
            for (DefaultQuery<String, Word<String>> wq : wordQs) {
                try {
                    tree.insert(wq.getInput(), wq.getOutput());
                } catch (ConflictException e) {
                    // a genuinely non-deterministic SUL answer vs. the loaded prefix; leave the
                    // loaded value authoritative and let the cache oracle above surface it.
                    LOGGER.warn("[resume] SUL answer conflicts with loaded prefix for {}",
                            wq.getInput());
                }
            }
        }

        // Answer the original queries from the (now populated) miss words.
        for (Query<String, Word<String>> q : missQueries) {
            Word<String> full = missWords.get(q.getInput().asList()).getOutput();
            q.answer(full.suffix(q.getSuffix().length()));
        }
    }

    // ---- minimal JSON reader for {"w":[...],"o":[...]} (no dependency on a JSON lib) -------- //
    static final class JsonLite {

        /** Parse one dump line, returning {wordSymbols, outputSymbols}. */
        static String[][] parseWO(String s) {
            int[] pos = {0};
            expect(s, pos, '{');
            List<String> w = null;
            List<String> o = null;
            while (true) {
                skipWs(s, pos);
                String key = parseString(s, pos);
                skipWs(s, pos);
                expect(s, pos, ':');
                skipWs(s, pos);
                List<String> arr = parseStringArray(s, pos);
                if ("w".equals(key)) {
                    w = arr;
                } else if ("o".equals(key)) {
                    o = arr;
                }
                skipWs(s, pos);
                char c = s.charAt(pos[0]++);
                if (c == '}') {
                    break;
                }
                if (c != ',') {
                    throw new IllegalArgumentException("expected , or }");
                }
            }
            if (w == null || o == null) {
                throw new IllegalArgumentException("missing w/o");
            }
            return new String[][] {w.toArray(new String[0]), o.toArray(new String[0])};
        }

        private static List<String> parseStringArray(String s, int[] pos) {
            expect(s, pos, '[');
            List<String> out = new ArrayList<>();
            skipWs(s, pos);
            if (s.charAt(pos[0]) == ']') {
                pos[0]++;
                return out;
            }
            while (true) {
                skipWs(s, pos);
                out.add(parseString(s, pos));
                skipWs(s, pos);
                char c = s.charAt(pos[0]++);
                if (c == ']') {
                    break;
                }
                if (c != ',') {
                    throw new IllegalArgumentException("expected , or ]");
                }
            }
            return out;
        }

        private static String parseString(String s, int[] pos) {
            expect(s, pos, '"');
            StringBuilder sb = new StringBuilder();
            while (true) {
                char c = s.charAt(pos[0]++);
                if (c == '"') {
                    break;
                }
                if (c == '\\') {
                    char e = s.charAt(pos[0]++);
                    switch (e) {
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case 'n': sb.append('\n'); break;
                        case 'r': sb.append('\r'); break;
                        case 't': sb.append('\t'); break;
                        case 'u':
                            sb.append((char) Integer.parseInt(s.substring(pos[0], pos[0] + 4), 16));
                            pos[0] += 4;
                            break;
                        default: throw new IllegalArgumentException("bad escape \\" + e);
                    }
                } else {
                    sb.append(c);
                }
            }
            return sb.toString();
        }

        private static void skipWs(String s, int[] pos) {
            while (pos[0] < s.length() && Character.isWhitespace(s.charAt(pos[0]))) {
                pos[0]++;
            }
        }

        private static void expect(String s, int[] pos, char c) {
            if (s.charAt(pos[0]++) != c) {
                throw new IllegalArgumentException("expected " + c);
            }
        }
    }
}
