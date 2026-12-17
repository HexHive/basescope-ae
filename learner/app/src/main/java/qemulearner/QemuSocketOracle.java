package qemulearner;

import de.learnlib.oracle.MembershipOracle.MealyMembershipOracle;
import de.learnlib.query.Query;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import net.automatalib.word.Word;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * SUL boundary for the QEMU-rehost learner.  A Mealy membership oracle that speaks a
 * tab-delimited line protocol to the Python {@code qemu_sul_server.py} over a Unix socket:
 *
 *   send:  SYM1 \t SYM2 \t ... \n
 *   recv:  OUT1 \t OUT2 \t ... \n     (len(out) == len(in))
 *
 * No JEP, no in-process Python.  Each query is one fork-from-milestone on the server side;
 * batches fan out across the server's instance pool via this oracle's thread pool.
 */
public class QemuSocketOracle implements MealyMembershipOracle<String, String> {

    private static final Logger LOGGER = LoggerFactory.getLogger(QemuSocketOracle.class);

    private final Path socketPath;
    private final ExecutorService pool;

    public QemuSocketOracle(String socketPath, int workers) {
        this.socketPath = Path.of(socketPath);
        this.pool = Executors.newFixedThreadPool(Math.max(1, workers));
    }

    private List<String> runWord(List<String> word) throws IOException {
        UnixDomainSocketAddress addr = UnixDomainSocketAddress.of(socketPath);
        try (SocketChannel ch = SocketChannel.open(addr)) {
            String req = String.join("\t", word) + "\n";
            ByteBuffer wb = ByteBuffer.wrap(req.getBytes(StandardCharsets.UTF_8));
            while (wb.hasRemaining()) {
                ch.write(wb);
            }
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            ByteBuffer rb = ByteBuffer.allocate(65536);
            boolean done = false;
            while (!done) {
                rb.clear();
                int n = ch.read(rb);
                if (n < 0) {
                    break;
                }
                rb.flip();
                while (rb.hasRemaining()) {
                    byte b = rb.get();
                    if (b == '\n') {
                        done = true;
                        break;
                    }
                    buf.write(b);
                }
            }
            String resp = buf.toString(StandardCharsets.UTF_8);
            if (resp.startsWith("ERROR\t")) {
                throw new IOException("SUL error: " + resp);
            }
            // split(-1) keeps trailing empties so length is preserved
            return resp.isEmpty() ? List.of() : Arrays.asList(resp.split("\t", -1));
        }
    }

    /**
     * Attempts per query before giving up.  The learner opens a FRESH connection per query,
     * so a single refused connect -- SUL restarting, socket churn under many workers, a
     * momentarily unavailable instance -- used to abort the whole campaign from inside
     * findCounterExample, discarding every query learned so far (7000+ in the run that
     * prompted this).  The SUL already refuses to die on one bad query; the client now
     * matches it.
     *
     * <p>This is also the diagnostic: a retry that SUCCEEDS means the failure was transient
     * (resource pressure, a dead instance out of the pool); a retry that fails identically
     * on the same word means that word deterministically takes the server down, which is a
     * bug to chase rather than to tolerate.  Both are logged.
     */
    private static final int QUERY_ATTEMPTS = 3;
    private static final long RETRY_BACKOFF_MS = 500;

    @Override
    public void processQuery(Query<String, Word<String>> query) {
        List<String> in = new ArrayList<>(query.getInput().asList());
        List<String> out = null;
        Exception last = null;
        for (int attempt = 1; attempt <= QUERY_ATTEMPTS; attempt++) {
            try {
                List<String> got = runWord(in);
                // A SHORT answer is retryable too, and is the more likely symptom: runWord
                // reads until '\n' but returns whatever it has on EOF, so a connection that
                // dies mid-reply yields a truncated word rather than an IOException.  Both
                // are the same underlying event -- the SUL went away mid-query.
                if (got.size() != in.size()) {
                    throw new IOException("short answer: got " + got.size()
                            + " outputs for " + in.size() + " inputs");
                }
                out = got;
                last = null;
                if (attempt > 1) {
                    LOGGER.warn("query recovered on attempt {}/{}: {}", attempt, QUERY_ATTEMPTS, in);
                }
                break;
            } catch (IOException e) {
                last = e;
                LOGGER.warn("query attempt {}/{} failed ({}): {}",
                            attempt, QUERY_ATTEMPTS, e.getMessage(), in);
                if (attempt < QUERY_ATTEMPTS) {
                    try {
                        Thread.sleep(RETRY_BACKOFF_MS * attempt);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
        }
        if (last != null) {
            // Exhausted.  If every attempt failed the same way the word itself is the
            // trigger, not the weather -- worth chasing rather than tolerating.
            throw new RuntimeException("query failed after " + QUERY_ATTEMPTS
                    + " attempts (SUL gone, or this word kills it): " + in, last);
        }
        Word<String> outputWord = Word.fromList(out);
        query.answer(outputWord.suffix(query.getSuffix().length()));
    }

    @Override
    public void processQueries(Collection<? extends Query<String, Word<String>>> queries) {
        List<Future<?>> futures = new ArrayList<>(queries.size());
        for (Query<String, Word<String>> q : queries) {
            futures.add(pool.submit(() -> processQuery(q)));
        }
        for (Future<?> f : futures) {
            try {
                f.get();
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        }
    }
}
