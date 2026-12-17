package qemulearner;

import de.learnlib.acex.AcexAnalyzers;
import de.learnlib.algorithm.LearningAlgorithm.MealyLearner;
import de.learnlib.algorithm.lstar.mealy.ExtensibleLStarMealyBuilder;
import de.learnlib.algorithm.ttt.mealy.TTTLearnerMealyBuilder;
import de.learnlib.algorithm.dhc.mealy.MealyDHCBuilder;
import de.learnlib.algorithm.kv.mealy.KearnsVaziraniMealyBuilder;
import de.learnlib.algorithm.lsharp.LSharpMealyBuilder;
import de.learnlib.algorithm.lsharp.Rule2;
import de.learnlib.algorithm.lsharp.Rule3;
import de.learnlib.filter.cache.mealy.MealyCacheOracle;
import de.learnlib.filter.cache.mealy.MealyCaches;
import de.learnlib.filter.statistic.oracle.MealyCounterOracle;
import de.learnlib.oracle.AdaptiveMembershipOracle;
import de.learnlib.oracle.EquivalenceOracle;
import de.learnlib.oracle.MembershipOracle.MealyMembershipOracle;
import de.learnlib.oracle.ThreadPool;
import de.learnlib.oracle.equivalence.MealyRandomWpMethodEQOracle;
import de.learnlib.oracle.parallelism.DynamicParallelAdaptiveOracle;
import de.learnlib.oracle.parallelism.ParallelOracleBuilders;
import de.learnlib.testsupport.MQ2AQWrapper;
import java.util.Collection;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import net.automatalib.word.Word;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.io.IOException;
import java.io.Writer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.function.Supplier;
import net.automatalib.alphabet.Alphabet;
import net.automatalib.alphabet.impl.ArrayAlphabet;
import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.serialization.dot.GraphDOT;

/**
 * Learner wiring for the QEMU-rehost SUL.  Same LearnLib stack as 0_active_learner
 * (counter -> tree cache -> Wp EQ oracle -> TTT/L*), but the input alphabet is loaded
 * from a plain-text file (one driver token per line, produced by sul/expand_alphabet.py)
 * so the sec-header presets (full/mid/min x +-timers) are chosen at run time, not baked in.
 */
public class Setup {

    private static final Logger LOGGER = LoggerFactory.getLogger(Setup.class);
    static final Random RANDOM_SEED = new Random(0x1337);

    // Equivalence-query budget PER ROUND (see the oracle construction below).  Configurable
    // (--eq-bound / EQ_BOUND) because it is the main cost knob of a campaign, but it is
    // ECHOED into the run banner and config.properties: the number a model was learned with
    // has to be recoverable from its output, or the model cannot be quoted.
    // Matched to the ORIGINAL learner (0_active_learner/Setup.java:432-438), which is what
    // the published models were learned with -- same oracle class, these parameters:
    //   minimal size 2, rnd length 2, bound 100   (QUECTEL: 8 / 30)
    // There is no max-LENGTH parameter on this oracle; minSize+rndLength IS the length
    // control, bounding the random middle section between the state-cover prefix and the
    // distinguishing suffix.  I had 1/3/10000 here, i.e. longer words and 100x the tests.
    static final int EQ_BOUND_DEFAULT = 100;
    static final int EQ_RND_LENGTH_DEFAULT = 2;
    static final int EQ_MAX_LEN_DEFAULT = 0;      // 0 = no cap on total test-word length
    // How many candidates to draw per wanted test word when a length cap is on.  The cap
    // rejects words, so without oversampling a capped round would test FEWER than eqBound.
    private static final int EQ_OVERSAMPLE = 10;
    // Hardcoded: the minimum is a floor on how much random middle every test word gets, and
    // 2 is what the original used for every non-QUECTEL target.  The knob worth having is
    // the EXPECTED length on top of it (EQ_RND_LENGTH), which is what actually moves the
    // distribution -- QUECTEL raised exactly that one, to 8.
    static final int EQ_MIN_SIZE = 2;

    public final Alphabet<String> inputAlphabet;
    public final MealyLearner<String, String> learner;
    public final EquivalenceOracle.MealyEquivalenceOracle<String, String> eqOracle;
    public final MealyCacheOracle<String, String> cacheOracle;
    public final MealyCounterOracle<String, String> counterOracle;
    /** Non-null when --max-queries bounded the run; bounds real SUL execs (see BudgetOracle). */
    public final BudgetOracle<String, String> budgetOracle;
    /** L#'s parallel adaptive oracle owns a non-daemon thread pool; null for other learners.
     *  App.shutdown() must stop it or the JVM won't exit after learning completes. */
    private ThreadPool parallelPool;

    Setup(MealyMembershipOracle<String, String> mqOracle, String learnerName, String alphabetFile)
            throws IOException {
        this(mqOracle, learnerName, alphabetFile, 1, null, 0);
    }

    Setup(MealyMembershipOracle<String, String> mqOracle, String learnerName, String alphabetFile,
            int workers)
            throws IOException {
        this(mqOracle, learnerName, alphabetFile, workers, null, 0);
    }

    Setup(MealyMembershipOracle<String, String> mqOracle, String learnerName, String alphabetFile,
            int workers, String cachePath)
            throws IOException {
        this(mqOracle, learnerName, alphabetFile, workers, cachePath, 0);
    }

    /**
     * @param cachePath  path to a query dump (cache.jsonl) to RESUME from, or null for a fresh
     *                   run.  When present, the SUL is wrapped in a {@link ReplayOracle} that
     *                   serves every logged query from a prefix-closed tree, so a fresh learner
     *                   replays its history without re-driving the SUL (see ReplayOracle).
     * @param maxQueries bound the campaign at N real SUL executions (0 = unbounded).  The bound
     *                   sits BELOW the replay cache, so replay-served history does not count --
     *                   only genuine new forks do.
     * @param eqBound    test words per EQUIVALENCE round (see the oracle below).  The main cost
     *                   knob of a campaign; it is echoed into the run banner so the number a
     *                   model was learned with stays attached to the model.
     */
    Setup(MealyMembershipOracle<String, String> mqOracle, String learnerName, String alphabetFile,
            int workers, String cachePath, long maxQueries)
            throws IOException {
        this(mqOracle, learnerName, alphabetFile, workers, cachePath, maxQueries, EQ_BOUND_DEFAULT);
    }

    Setup(MealyMembershipOracle<String, String> mqOracle, String learnerName, String alphabetFile,
            int workers, String cachePath, long maxQueries, int eqBound)
            throws IOException {
        this(mqOracle, learnerName, alphabetFile, workers, cachePath, maxQueries, eqBound,
             EQ_RND_LENGTH_DEFAULT);
    }

    Setup(MealyMembershipOracle<String, String> mqOracle, String learnerName, String alphabetFile,
            int workers, String cachePath, long maxQueries, int eqBound, int eqRndLength)
            throws IOException {
        this(mqOracle, learnerName, alphabetFile, workers, cachePath, maxQueries, eqBound,
             eqRndLength, EQ_MAX_LEN_DEFAULT);
    }

    Setup(MealyMembershipOracle<String, String> mqOracle, String learnerName, String alphabetFile,
            int workers, String cachePath, long maxQueries, int eqBound, int eqRndLength,
            int eqMaxLen)
            throws IOException {
        List<String> syms = new ArrayList<>();
        for (String line : Files.readAllLines(Paths.get(alphabetFile))) {
            // strip inline "  # comment" then trim; skip blank and full-line "#" comments.
            int hash = line.indexOf('#');
            String s = (hash >= 0 ? line.substring(0, hash) : line).trim();
            if (!s.isEmpty()) {
                syms.add(s);
            }
        }
        this.inputAlphabet = new ArrayAlphabet<>(syms.toArray(new String[0]));
        System.out.println("Alphabet size: " + syms.size() + " (" + alphabetFile + ")");

        // Oracle chain (top -> bottom): tree cache -> counter -> [replay] -> [budget] -> SUL.
        //  - budget (bounds REAL SUL execs; --max-queries, default off) sits at the BOTTOM so a
        //    resume's replay-served history does not count against it -- only new forks do.
        //  - replay (RESUME; --run-dir cache.jsonl) serves logged queries from disk and forwards
        //    genuine misses down to the budget/SUL.
        MealyMembershipOracle<String, String> base = mqOracle;
        if (maxQueries > 0) {
            this.budgetOracle = new BudgetOracle<>(base, maxQueries);
            base = this.budgetOracle;
        } else {
            this.budgetOracle = null;
        }
        if (cachePath != null && Files.exists(Paths.get(cachePath))) {
            base = new ReplayOracle(cachePath, inputAlphabet, base);
        }
        // counter -> tree cache (never re-runs a seen word) -> EQ oracle
        this.counterOracle = new MealyCounterOracle<>(base);
        this.cacheOracle = MealyCaches.createTreeCache(inputAlphabet, counterOracle);
        // PREFIX-CLOSED, BATCHED equivalence oracle.  The W-method's transition cover is
        // prefix-closed, so its test words share prefixes maximally -> the snapshot tree
        // resumes almost every query from a cached node instead of re-camping (this is
        // the query pattern the cache is built for).
        //
        // EQUIVALENCE: randomised Wp-method, bounded at eqBound tests per round.
        //
        // Full W-method is intractable here.  Its cost per round is
        //     |state cover| x (1 + |S| + |S|^2) x |W|
        // and this alphabet is 44 symbols, so the middle section alone is 1981 words per
        // state-cover prefix -- ~10^5 test words per round for a 10-state hypothesis, with
        // a fresh round after every counterexample.
        //
        // Random Wp keeps the STRUCTURE and samples it: each test is
        //     random state-cover prefix . random middle section . random suffix from W
        // so every test reaches a known state on purpose and ends with something that can
        // actually distinguish states.  Uniformly random WORDS would not: with 44 symbols a
        // random sequence is rejected by the UE within a message or two and never reaches
        // the states that matter, which here sit behind MIB-SIB1-Setup-Auth-SMC.
        //
        // The trade: this is a stopping rule, not a proof.  W-method (up to |H|+lookahead
        // states) says "no counterexample EXISTS"; this says "none found in EQ_BOUND
        // structured tests".  model-final.dot should be read that way, and the bound belongs
        // in any write-up of a campaign.
        //
        // Seeded from RANDOM_SEED so a campaign is reproducible -- an artifact whose model
        // depends on unseeded RNG cannot be re-run to the same result.
        //
        // PARALLELISM: AbstractTestWordEQOracle only fans test words out to
        // processQueries() (-> the QemuSocketOracle worker pool) when batchSize > 1; at
        // batchSize == 1 it calls the SINGULAR processQuery() one test word at a time, which
        // is the peak_par=1 we saw during findCounterExample.  Pass the worker count as the
        // batch size so a round of test words dispatches `workers`-wide and matches the pool.
        // (TTT's own membership/refinement queries already batch via closeTransitions +
        // initTransitions -> processQueries, so this closes the last serial phase.)
        int eqBatch = Math.max(1, workers);
        // EQ_MAX_LEN: hard ceiling on TOTAL test-word length.  The goal is to APPROXIMATE the
        // state machine, so preferring short words is a deliberate choice, not a compromise --
        // it keeps queries cheap and focuses them on shallow, reachable behaviour.
        //
        // Two things it needs to be honest.  (1) The cap rejects words, so we draw
        // EQ_OVERSAMPLE x as many candidates and take the first eqBound that fit; otherwise a
        // capped round quietly tests fewer words than asked.  (2) The state-cover prefix grows
        // with the hypothesis, so the reject rate RISES over a campaign -- eventually a round
        // can test almost nothing and report "no counterexample", which is indistinguishable
        // from convergence.  So every round logs what it actually tested.
        this.eqOracle = eqMaxLen > 0
                ? new LengthCappedWp(cacheOracle, eqRndLength, eqBound, eqBatch, eqMaxLen)
                : new MealyRandomWpMethodEQOracle<String, String>(
                        cacheOracle,
                        EQ_MIN_SIZE,    // minimal middle-section length (the word-length control,
                        eqRndLength,    //   with this expected ADDITIONAL random length on top)
                        eqBound,        // hard cap on test words per equivalence round
                        RANDOM_SEED,
                        eqBatch);       // batchSize -> concurrent EQ queries across the pool

        switch (learnerName) {
            case "ttt":
                this.learner = new TTTLearnerMealyBuilder<String, String>()
                        .withAnalyzer(AcexAnalyzers.BINARY_SEARCH_FWD)
                        .withOracle(cacheOracle)
                        .withAlphabet(inputAlphabet)
                        .create();
                break;
            case "lstar":
                this.learner = new ExtensibleLStarMealyBuilder<String, String>()
                        .withOracle(cacheOracle)
                        .withAlphabet(inputAlphabet)
                        .create();
                break;
            case "dhc":
                // Direct Hypothesis Construction: rebuilds the whole hypothesis each round,
                // querying ALL transitions breadth-first -> naturally WIDE, low-valley batches
                // (best core utilisation of the bunch; medium total queries).
                this.learner = new MealyDHCBuilder<String, String>()
                        .withOracle(cacheOracle)
                        .withAlphabet(inputAlphabet)
                        .create();
                break;
            case "kv":
                // Kearns-Vazirani: discrimination-tree, query-frugal like TTT but simpler;
                // largely incremental (expect low peak_par, few total queries).
                this.learner = new KearnsVaziraniMealyBuilder<String, String>()
                        .withAlphabet(inputAlphabet)
                        .withOracle(cacheOracle)
                        .withCounterexampleAnalyzer(AcexAnalyzers.BINARY_SEARCH_FWD)
                        .create();
                break;
            case "lsharp":
                // L# (LSharp): the most query-frugal learner -- it drives ADAPTIVE queries
                // (each next symbol chosen from the previous output) against an observation
                // tree, so it needs an AdaptiveMembershipOracle, not a plain MealyMembership-
                // Oracle.  MQ2AQWrapper bridges one to the other.
                //
                // PARALLELISM -- and its HONEST CEILING.  Two independent facts from the
                // 0.19 jars decide how parallel L# can be:
                //   (1) L#'s membership phase is SERIAL BY ALGORITHM.  LSOracle only ever
                //       calls oracle.processQuery() (singular) -- it never issues a batch --
                //       and it blocks on each adaptive query's result before choosing the
                //       next.  No oracle wrapper can conjure concurrency L# does not offer:
                //       during MQ, peak_par stays ~1.  That frugality (far fewer queries than
                //       TTT/L*) IS L#'s trade for the lost parallelism.
                //   (2) The one place L# fans out is EQUIVALENCE, and that already runs
                //       through the shared batched W-method eqOracle above (batchSize=workers).
                // So we still wrap the adaptive oracle in a POOLED parallel adaptive oracle:
                // it costs almost nothing (every membership query is a heavyweight QEMU fork,
                // so thread-dispatch overhead is noise) and it means the instant L# -- or a
                // future counterexample path -- ever hands over more than one adaptive query,
                // it fans out `workers`-wide for free.  The wrapper also routes L#'s queries
                // through the SAME thread-safe MealyCounterOracle (AtomicLong counters) as the
                // EQ path, so the query/symbol stats stay unified.
                //
                // Deliberately BYPASSES the tree cache: MealyCacheOracle is not concurrency-
                // safe (its incremental tree mutates on insert) and L# keeps its own
                // observation tree, so caching would add a data race for little dedup gain.
                // Each pool thread gets its OWN MQ2AQWrapper (it holds a mutable WordBuilder);
                // they share only the thread-safe counter + the stateless socket SUL.
                Supplier<AdaptiveMembershipOracle<String, String>> aqSupplier =
                        () -> new MQ2AQWrapper<>(counterOracle);
                DynamicParallelAdaptiveOracle<String, String> parallelAq =
                        ParallelOracleBuilders.newDynamicParallelAdaptiveOracle(aqSupplier)
                                .withPoolSize(Math.max(1, workers))
                                .withBatchSize(1)   // one adaptive query per job -> max fan-out
                                .create();
                this.parallelPool = parallelAq;     // App.shutdown() stops this non-daemon pool
                this.learner = new LSharpMealyBuilder<String, String>()
                        .withAlphabet(inputAlphabet)
                        .withOracle(parallelAq)
                        .withRandom(RANDOM_SEED)
                        .withRule2(Rule2.ADS)       // adaptive distinguishing sequences
                        .withRule3(Rule3.SEPSEQ)    // separating-sequence extension
                        .create();
                break;
            default:
                throw new IllegalArgumentException("unknown learner: " + learnerName
                        + " (use ttt|lstar|dhc|kv|lsharp)");
        }
    }

    /** Stop any learner-owned thread pool (L#'s parallel adaptive oracle) so the JVM can exit
     *  once learning finishes.  No-op for the non-parallel learners. */
    void shutdown() {
        if (parallelPool != null) {
            parallelPool.shutdownNow();
        }
    }

    /**
     * Write the current hypothesis as .dot.  Returns false if it could not be written.
     *
     * <p>Writes to a temp file and renames on success.  GraphDOT.write can throw PART WAY
     * THROUGH -- a budget exception fires mid-refinement and leaves the hypothesis with an
     * undefined transition, so the walk NPEs on a null state -- and writing in place left a
     * TRUNCATED .dot behind: no closing brace, unparseable by pydot, which made seed
     * generation silently produce zero seeds.  A partial model is worse than none, because
     * it looks like a model.
     */
    boolean dumpModel(String outDir, int round) {
        MealyMachine<?, String, ?, String> m = learner.getHypothesisModel();
        String name = (round < 0) ? "model-final" : String.format("model-%03d", round);
        Path tmp = Paths.get(outDir, name + ".dot.tmp");
        try {
            try (Writer w = Files.newBufferedWriter(tmp)) {
                GraphDOT.write(m, inputAlphabet, w);
            }
            Files.move(tmp, Paths.get(outDir, name + ".dot"),
                       StandardCopyOption.REPLACE_EXISTING);
            return true;
        } catch (Exception e) {
            System.err.println("dumpModel failed: " + e);
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException ignored) {
                // best effort
            }
            return false;
        }
    }

    /**
     * Random Wp-method with a hard ceiling on TOTAL test-word length.
     *
     * <p>Draws {@link #EQ_OVERSAMPLE}x the wanted number of candidates from the normal
     * generator and keeps the first {@code bound} that fit under {@code maxLen}, so a capped
     * round still tests as many words as an uncapped one whenever enough short ones exist.
     *
     * <p>Words are FILTERED, never truncated: the distinguishing suffix is the only part that
     * can expose a difference, so a truncated word is not a weaker test, it is a useless one.
     *
     * <p>Each round reports how many candidates it had to draw, because the reject rate grows
     * with the hypothesis (longer state-cover prefixes) and a round that tests 12 of 100 words
     * otherwise looks exactly like a round that tested 100 and found nothing.
     */
    private static final class LengthCappedWp extends MealyRandomWpMethodEQOracle<String, String> {
        private final int bound;
        private final int maxLen;

        LengthCappedWp(MealyMembershipOracle<String, String> oracle, int rndLength, int bound,
                       int batch, int maxLen) {
            super(oracle, EQ_MIN_SIZE, rndLength, bound * EQ_OVERSAMPLE, RANDOM_SEED, batch);
            this.bound = bound;
            this.maxLen = maxLen;
        }

        @Override
        protected Stream<Word<String>> generateTestWords(
                MealyMachine<?, String, ?, String> hypothesis, Collection<? extends String> inputs) {
            AtomicInteger drawn = new AtomicInteger();
            AtomicInteger kept = new AtomicInteger();
            return super.generateTestWords(hypothesis, inputs)
                    .peek(w -> drawn.incrementAndGet())
                    .filter(w -> w.length() <= maxLen)
                    .limit(bound)
                    .peek(w -> {
                        if (kept.incrementAndGet() == bound) {
                            LOGGER.info("eq round: {} words <= {} symbols, from {} candidates",
                                        bound, maxLen, drawn.get());
                        }
                    })
                    .onClose(() -> {
                        if (kept.get() < bound) {
                            LOGGER.warn("eq round TESTED ONLY {}/{} words (max-len {} rejected "
                                        + "{} of {} candidates) -- 'no counterexample' from such "
                                        + "a round is weak evidence, not convergence",
                                        kept.get(), bound, maxLen,
                                        drawn.get() - kept.get(), drawn.get());
                        }
                    });
        }
    }
}
