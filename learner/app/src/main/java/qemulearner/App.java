package qemulearner;

import de.learnlib.query.DefaultQuery;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Properties;
import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.word.Word;

/**
 * qemu_learner entry point.  Active Mealy learning of the QEMU-rehosted baseband via a
 * socket SUL (QemuSocketOracle -> qemu_sul_server.py).  No JEP; one fork-from-milestone
 * per query.
 *
 *   App --alphabet-file A --run-dir D [--socket S] [--learner ttt|lstar|dhc|kv|lsharp]
 *       [--workers N] [--max-queries N]
 *
 * RESUME model.  A run lives in one directory (--run-dir, e.g. run-out/run-2026_08_06_12_00_00):
 *   - cache.jsonl   the query dump the Python SUL appends to (RALPH_SUL_DUMP).  On resume it is
 *                   replayed through a {@link ReplayOracle} so historical queries are answered
 *                   from disk and only genuinely new words fork the SUL.  The learner keeps no
 *                   serialized state -- it re-derives over the warm cache -- so ANY learner
 *                   resumes, and a conflict is recovered simply by dropping the poisoned tail of
 *                   this file (the Python SUL does that at startup; see LEARN_RESUME_DROP).
 *   - config.properties   the run's configuration (learner, alphabet + its sha256, workers).
 *                   Written on a fresh run; on resume it is validated: the alphabet MUST match
 *                   (the cache is keyed by it); a different learner only warns (the cache is
 *                   learner-agnostic).
 *   - model-*.dot   per-round hypotheses.
 *
 * --max-queries N bounds a campaign at N SUL executions (cache misses): when the budget is hit
 * the learner stops cleanly, dumps model-final, and exits 0 (see {@link BudgetOracle}).
 */
public final class App {

    private App() {}

    public static void main(String[] args) throws IOException {
        String socket = "/tmp/qemu_sul.sock";
        String learner = "ttt";
        String alphabetFile = null;
        String runDir = null;
        int workers = 1;
        long maxQueries = 0;   // 0 = unbounded (learn until convergence)
        int eqBound = Setup.EQ_BOUND_DEFAULT;   // test words per equivalence round
        int eqRndLength = Setup.EQ_RND_LENGTH_DEFAULT;  // expected random middle length
        int eqMaxLen = Setup.EQ_MAX_LEN_DEFAULT;        // 0 = no cap on total word length

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--socket":        socket = args[++i]; break;
                case "--learner":       learner = args[++i]; break;
                case "--alphabet-file": alphabetFile = args[++i]; break;
                case "--workers":       workers = Integer.parseInt(args[++i]); break;
                case "--run-dir":       runDir = args[++i]; break;
                case "--out":           runDir = args[++i]; break;   // back-compat alias
                case "--max-queries":   maxQueries = Long.parseLong(args[++i]); break;
                case "--eq-bound":      eqBound = Integer.parseInt(args[++i]); break;
                case "--eq-rnd-length": eqRndLength = Integer.parseInt(args[++i]); break;
                case "--eq-max-len":    eqMaxLen = Integer.parseInt(args[++i]); break;
                default: System.err.println("unknown arg: " + args[i]);
            }
        }
        if (alphabetFile == null || runDir == null) {
            System.err.println("usage: App --alphabet-file F --run-dir D [--socket S] "
                    + "[--learner ttt|lstar|dhc|kv|lsharp] [--workers N] [--max-queries N] "
                    + "[--eq-bound N] [--eq-rnd-length N] [--eq-max-len N]");
            System.exit(1);
        }
        Files.createDirectories(Paths.get(runDir));

        // ---- resume vs fresh: driven purely by whether this run dir already has a cache -------- #
        String cachePath = Paths.get(runDir, "cache.jsonl").toString();
        boolean resuming = Files.exists(Paths.get(cachePath))
                && Files.size(Paths.get(cachePath)) > 0;
        String alphabetSha = sha256(Paths.get(alphabetFile));
        reconcileConfig(runDir, learner, alphabetFile, alphabetSha, workers, resuming);

        System.out.println("====== " + (resuming ? "RESUMING" : "NEW RUN") + " in " + runDir
                + " (" + learner + ", " + workers + " workers"
                + (maxQueries > 0 ? ", budget=" + maxQueries + " execs" : "")
                + ", eq-bound=" + eqBound + ", eq-rnd-length=" + eqRndLength
                + (eqMaxLen > 0 ? ", eq-max-len=" + eqMaxLen : "") + ") ======");

        QemuSocketOracle oracle = new QemuSocketOracle(socket, workers);
        // Pass `workers` so the EQ oracle batches test words `workers`-wide and fans out across
        // the pool; pass the cache so a resume replays history instead of re-driving the SUL;
        // pass maxQueries so the campaign is bounded at N SUL execs.
        Setup setup = new Setup(oracle, learner, alphabetFile, workers,
                resuming ? cachePath : null, maxQueries, eqBound, eqRndLength, eqMaxLen);

        int round = 0;
        try {
            setup.learner.startLearning();
            MealyMachine<?, String, ?, String> hyp = setup.learner.getHypothesisModel();
            while (true) {
                setup.dumpModel(runDir, round);
                long execs = setup.counterOracle.getQueryCounter().getCount();
                long syms = setup.counterOracle.getSymbolCounter().getCount();
                System.out.println("[round " + round + "] states=" + hyp.size()
                        + " execs=" + execs + " symbols=" + syms);
                DefaultQuery<String, Word<String>> cex =
                        setup.eqOracle.findCounterExample(hyp, setup.inputAlphabet);
                if (cex == null) {
                    System.out.println("Learning complete! states=" + hyp.size()
                            + " total execs=" + setup.counterOracle.getQueryCounter().getCount()
                            + " symbols=" + setup.counterOracle.getSymbolCounter().getCount()
                            + " -> " + runDir + "/model-final.dot");
                    setup.dumpModel(runDir, -1);
                    break;
                }
                System.out.println("CEX: " + cex.getInput() + " -> " + cex.getOutput());
                setup.learner.refineHypothesis(cex);
                hyp = setup.learner.getHypothesisModel();
                round++;
            }
        } catch (BudgetOracle.BudgetExhaustedException e) {
            // Bounded run: stop cleanly, dump the last complete hypothesis as the final model.
            MealyMachine<?, String, ?, String> hyp = setup.learner.getHypothesisModel();
            System.out.println("Budget reached (" + e.getMessage() + "); stopping at round "
                    + round + " states=" + hyp.size()
                    + " total execs=" + setup.counterOracle.getQueryCounter().getCount()
                    + " symbols=" + setup.counterOracle.getSymbolCounter().getCount()
                    + " -> " + runDir + "/model-final.dot");
            // The budget fires mid-refinement, so the CURRENT hypothesis can be incomplete
            // and unwritable.  Fall back to the last round that dumped cleanly rather than
            // leaving model-final.dot missing -- that file is what every downstream step
            // (seed generation) reads.
            if (!setup.dumpModel(runDir, -1) && round > 0) {
                Path last = Paths.get(runDir, String.format("model-%03d.dot", round - 1));
                if (Files.exists(last)) {
                    Files.copy(last, Paths.get(runDir, "model-final.dot"),
                               StandardCopyOption.REPLACE_EXISTING);
                    System.out.println("(current hypothesis was mid-refinement and could not "
                            + "be written; model-final.dot is round " + (round - 1) + ")");
                }
            }
        }
        // Stop L#'s parallel adaptive oracle pool (non-daemon threads) so the JVM exits.
        setup.shutdown();
        // Force a clean exit: the QemuSocketOracle worker pool (used by EVERY learner) holds
        // non-daemon threads blocked on the SUL socket, so a plain `return` from main() hangs
        // the JVM after a bounded/converged run (the campaign then never sees the learner exit).
        // Everything is already flushed to disk (model-final + config), so exit 0 now.
        System.out.flush();
        System.exit(0);
    }

    /**
     * Write config.properties on a fresh run; validate it on resume.  The alphabet (by sha256)
     * MUST match -- the cache is keyed by the input symbols, so resuming with a different
     * alphabet is meaningless.  A different learner only warns: the cache is just input->output,
     * so it is valid to resume, say, a TTT dump with L*.
     */
    private static void reconcileConfig(String runDir, String learner, String alphabetFile,
            String alphabetSha, int workers, boolean resuming) throws IOException {
        Path cfg = Paths.get(runDir, "config.properties");
        Properties p = new Properties();
        if (resuming && Files.exists(cfg)) {
            try (var in = Files.newInputStream(cfg)) {
                p.load(in);
            }
            String savedSha = p.getProperty("alphabet.sha256", "");
            if (!savedSha.isEmpty() && !savedSha.equals(alphabetSha)) {
                System.err.println("[resume] ABORT: alphabet changed since this run was created "
                        + "(saved sha " + savedSha + " != current " + alphabetSha + "). The cache "
                        + "is keyed by the alphabet; resume with the original --alphabet-file.");
                System.exit(2);
            }
            String savedLearner = p.getProperty("learner", "");
            if (!savedLearner.isEmpty() && !savedLearner.equals(learner)) {
                System.out.println("[resume] NOTE: learner changed " + savedLearner + " -> "
                        + learner + " (fine -- the replay cache is learner-agnostic).");
            }
            System.out.println("[resume] config validated against " + cfg);
            return;
        }
        // fresh run: record the config
        p.setProperty("learner", learner);
        p.setProperty("alphabet.file", alphabetFile);
        p.setProperty("alphabet.sha256", alphabetSha);
        p.setProperty("workers", Integer.toString(workers));
        try (var out = Files.newOutputStream(cfg)) {
            p.store(out, "qemu_learner run config");
        }
    }

    private static String sha256(Path file) throws IOException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] h = md.digest(Files.readAllBytes(file));
            StringBuilder sb = new StringBuilder(h.length * 2);
            for (byte b : h) {
                sb.append(Character.forDigit((b >> 4) & 0xf, 16));
                sb.append(Character.forDigit(b & 0xf, 16));
            }
            return sb.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IOException(e);   // SHA-256 is always present on a conformant JRE
        }
    }
}
