package qemulearner;

import de.learnlib.oracle.MembershipOracle.MealyMembershipOracle;
import de.learnlib.query.Query;
import java.util.Collection;
import java.util.concurrent.atomic.AtomicLong;
import net.automatalib.word.Word;

/**
 * Caps a learning campaign at a fixed number of SUL executions (real membership queries
 * that MISS the cache).  Sits BELOW the cache/counter, so it counts only words that are
 * actually run on the UE -- the same quantity the exec/s benchmark reports.
 *
 * When the budget is exhausted it throws {@link BudgetExhaustedException} from inside the
 * next batch; App catches it, dumps the current hypothesis, and exits 0.  This is a hard
 * ceiling: a single {@code processQueries} batch may overshoot by up to (batchSize-1).
 */
public final class BudgetOracle<I, O> implements MealyMembershipOracle<I, O> {

    /** Unchecked so it unwinds cleanly out of LearnLib's internals. */
    public static final class BudgetExhaustedException extends RuntimeException {
        BudgetExhaustedException(long spent, long budget) {
            super("query budget exhausted: " + spent + " >= " + budget);
        }
    }

    private final MealyMembershipOracle<I, O> delegate;
    private final long budget;
    private final AtomicLong spent = new AtomicLong();

    public BudgetOracle(MealyMembershipOracle<I, O> delegate, long budget) {
        this.delegate = delegate;
        this.budget = budget;
    }

    public long spent() {
        return spent.get();
    }

    @Override
    public void processQueries(Collection<? extends Query<I, Word<O>>> queries) {
        if (spent.get() >= budget) {
            throw new BudgetExhaustedException(spent.get(), budget);
        }
        delegate.processQueries(queries);
        if (spent.addAndGet(queries.size()) >= budget) {
            throw new BudgetExhaustedException(spent.get(), budget);
        }
    }
}
