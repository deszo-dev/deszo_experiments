import com.fasterxml.jackson.databind.ObjectMapper;
import org.neo4j.configuration.GraphDatabaseSettings;
import org.neo4j.dbms.api.DatabaseManagementServiceBuilder;
import org.neo4j.graphdb.GraphDatabaseService;
import org.neo4j.graphdb.TransactionTerminatedException;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.*;

// One local JSON line per request. The Rust adapter owns the query text.
// No server, network driver, plugin or data files outside the disposable store.
class Embedded {
    record Query(String text, Map<String,Object> params) {}
    record Request(List<Query> statements, boolean plan, int cancel,
                   List<Long> counts, boolean interrupt, boolean race) {}

    static Object execute(GraphDatabaseService db, Request request, CyclicBarrier barrier) throws Exception {
        var rows = new ArrayList<Object>();
        try (var tx = db.beginTx()) {
            if (barrier != null) barrier.await(20, TimeUnit.SECONDS);
            if (request.cancel() > 0) {
                try (var r = tx.execute("MATCH (s:Snapshot) RETURN s.code")) {
                    if (!r.hasNext()) throw new IllegalStateException("no snapshot");
                    Thread.sleep(request.cancel());
                    tx.terminate();
                    // The transaction must actually reject a subsequent mandatory read.
                    try (var retry = tx.execute("MATCH (s:Snapshot) RETURN s.code")) {
                        retry.next();
                        throw new IllegalStateException("cancellation ignored");
                    } catch (TransactionTerminatedException expected) {
                        return true;
                    }
                }
            }
            for (var q : request.statements()) {
                try (var result = tx.execute(q.text(), q.params())) {
                    if (request.plan()) return result.getExecutionPlanDescription().toString();
                    while (result.hasNext()) {
                        var row = result.next();
                        if (row.size() != 1) throw new IllegalStateException("expected one column");
                        rows.add(row.values().iterator().next());
                    }
                }
            }
            // Abort before commit on key collisions and missing relationship endpoints.
            if (request.counts() != null && !request.counts().equals(rows)) return false;
            if (request.interrupt()) {
                tx.terminate();
                return false;
            }
            tx.commit();
            if (request.counts() != null) return true;
            return rows;
        }
    }

    static Object submit(GraphDatabaseService db, Request request) throws Exception {
        if (!request.race()) return execute(db, request, null);
        var barrier = new CyclicBarrier(2);
        try (var workers = Executors.newFixedThreadPool(2)) {
            Callable<Object> delivery = () -> execute(db, request, barrier);
            var a = workers.submit(delivery);
            var b = workers.submit(delivery);
            return List.of(a.get(), b.get());
        }
    }

    public static void main(String[] args) throws Exception {
        var out = System.out;
        System.setOut(System.err);
        var json = new ObjectMapper();
        long pageCache = Long.parseLong(System.getenv("KG_PAGE_CACHE")) << 20;
        var service = new DatabaseManagementServiceBuilder(Path.of("/work/neo"))
            .setConfig(GraphDatabaseSettings.pagecache_memory, pageCache)
            .setConfig(GraphDatabaseSettings.preallocate_logical_logs, false)
            .build();
        try (var in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
            var db = service.database("neo4j");
            for (String line; (line = in.readLine()) != null;) {
                var request = json.readValue(line, Request.class);
                out.println(json.writeValueAsString(submit(db, request)));
            }
        } finally {
            service.shutdown();
        }
    }
}
