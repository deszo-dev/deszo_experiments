import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.JsonNode;
import org.neo4j.graphdb.Label;
import org.neo4j.graphdb.Transaction;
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

    // Run after all nodes in a package are staged and before commit. Follow
    // database references to recover every proof, never trust a submitted ID set.
    static class Rejected extends RuntimeException {
        Rejected(String field) { super(field); }
    }

    static class Integrity {
        static final ObjectMapper json = new ObjectMapper();
        final Transaction tx;

        Integrity(Transaction tx) { this.tx = tx; }

        void check(boolean ok, String message) {
            if (!ok) throw new Rejected(message);
        }

        String key(JsonNode n, String field) {
            var v = n.path(field);
            check(v.isTextual() && !v.textValue().isEmpty(), "missing " + field);
            return v.textValue();
        }

        JsonNode get(String bucket, String id) throws IOException {
            var label = switch (bucket) {
                case "entities", "concepts", "predicates" -> "Term";
                case "assertions" -> "Assertion";
                case "observations" -> "Observation";
                case "sources" -> "Source";
                case "versions" -> "Version";
                case "evidence" -> "Evidence";
                case "relations" -> "Relation";
                case "attempts" -> "Attempt";
                case "certificates" -> "Certificate";
                default -> throw new IllegalArgumentException(bucket);
            };
            var node = tx.findNode(Label.label(label), "code", id);
            check(node != null && bucket.equals(node.getProperty("bucket")), "missing " + bucket);
            return json.readTree((String) node.getProperty("doc"));
        }

        void canonical(String bucket, JsonNode r) throws IOException {
            switch (bucket) {
                case "entities" -> {
                    if (r.hasNonNull("parent")) {
                        check(!r.get("id").equals(r.get("parent")), "self parent");
                        get("entities", key(r,"parent"));
                    }
                }
                case "archive" -> get("entities", key(r,"id"));
                case "assertions" -> {
                    var b = r.path("body");
                    var subject = get("entities", key(b,"subject_id"));
                    var pred = get("predicates", key(b,"predicate_id") + "@" + b.path("predicate_version").asText());
                    var obj = b.path("object");
                    switch (key(obj,"kind")) {
                        case "entity_ref" -> get("entities", key(obj,"id"));
                        case "concept_ref" -> get("concepts", key(obj,"id"));
                        case "quantity" -> {}
                        default -> throw new Rejected("object kind");
                    }
                    String kind = key(obj,"kind").equals("quantity") ? "quantity" : "reference";
                    check(key(pred,"object").equals(kind) && key(subject,"kind").equals(key(pred,"subject")), "signature");
                }
                case "relations" -> {
                    String a = key(r,"src"), b = key(r,"dst");
                    check(!a.equals(b), "self relation");
                    switch (key(r,"kind")) {
                        case "instance_of","related_to","part_of" -> { get("entities",a); get("concepts",b); }
                        case "subclass_of" -> { get("concepts",a); get("concepts",b); }
                        case "subproperty_of" -> { get("predicates",a); get("predicates",b); }
                        default -> throw new Rejected("relation kind");
                    }
                }
                case "versions" -> get("sources",key(r,"source"));
                case "evidence" -> get("versions",key(r,"version"));
                case "observations" -> {
                    get("assertions",key(r,"assertion"));
                    get("evidence",key(r,"evidence"));
                }
                case "events" -> {
                    get("assertions",key(r,"assertion"));
                    if (r.hasNonNull("replacement")) get("assertions",key(r,"replacement"));
                }
                case "attempts" -> get("entities",key(r,"subject"));
                case "certificates" -> {
                    get("entities",key(r,"subject"));
                    get("predicates",key(r,"predicate"));
                    check(r.path("items").isArray(),"items");
                    for (var id : r.get("items")) get("entities",id.asText());
                }
            }
        }

        void materialized(String bucket, JsonNode r, Object sources) throws IOException {
            boolean cache = bucket.equals("cached");
            var facts = r.path(cache ? "proof" : "facts");
            String acl = key(r,"access");
            check(facts.isArray(),"proof array");
            var origins = new TreeSet<String>();
            for (var fact : facts) {
                var o = get("observations",key(fact,"observation"));
                var a = get("assertions",key(o,"assertion"));
                var e = get("evidence",key(o,"evidence"));
                var v = get("versions",key(e,"version"));
                var s = get("sources",key(v,"source"));
                var b = a.path("body");
                check(acl.equals(key(b,"access_scope")) && acl.equals(key(s,"access")),"scope");
                check(!cache || key(b,"subject_id").equals(key(r,"subject")),"subject");
                var canonical = json.createObjectNode();
                canonical.put("observation",key(o,"id")).put("assertion",key(a,"id"))
                    .put("evidence",key(e,"id")).put("source_version",key(v,"id"))
                    .put("source",key(s,"id")).put("origin",key(s,"origin"));
                for (var f : List.of("object","polarity","quantifier")) canonical.set(f,b.get(f));
                check(canonical.equals(fact),"inconsistent chain");
                origins.add(key(s,"id"));
            }
            check(new ArrayList<>(origins).equals(sources),"dependencies");
            if (!cache) return;
            String status = key(r,"status"), subject = key(r,"subject");
            if (facts.isEmpty()) {
                check(!Set.of("SATISFIED","PARTIAL","CONFLICT").contains(status)
                    && (!status.equals("EXPLICIT_NEGATIVE") || r.hasNonNull("certificate")), "empty proof");
            }
            if (r.hasNonNull("certificate")) {
                var cert = r.get("certificate");
                check(cert.equals(get("certificates",key(cert,"id"))) && acl.equals(key(cert,"access"))
                    && subject.equals(key(cert,"subject")),"certificate");
            }
            check(r.path("edges").isArray() && r.path("parts").isArray(),"cache arrays");
            for (var edge : r.get("edges")) {
                var stored = get("relations",key(edge,"id"));
                check(acl.equals(key(stored,"access")) && key(stored,"state").equals("approved")
                    && stored.get("version").equals(edge.get("version")), "relation");
            }
            for (var part : r.get("parts")) if (part.hasNonNull("attempt")) {
                var attempt = get("attempts",key(part,"attempt"));
                check(acl.equals(key(attempt,"access")) && subject.equals(key(attempt,"subject"))
                    && key(attempt,"part").equals(key(part,"part")), "attempt");
            }
        }

        void validate(Request request) throws IOException {
            for (var q : request.statements()) {
                if (!(q.params().get("rows") instanceof List<?> entries)) continue;
                for (var item : entries) {
                    var row = (Map<?,?>) item;
                    if (!row.containsKey("bucket")) continue;
                    var bucket = (String) row.get("bucket");
                    var doc = json.readTree((String) row.get("doc"));
                    if (bucket.equals("research") || bucket.equals("cached"))
                        materialized(bucket,doc,row.get("sources"));
                    else canonical(bucket,doc);
                }
            }
        }
    }

    static Object execute(GraphDatabaseService db, Request request, CyclicBarrier barrier) throws Exception {
        var rows = new ArrayList<Object>();
        long deadline = Long.parseLong(System.getenv().getOrDefault("KG_TX_MS", "0"));
        try (var tx = deadline > 0 ? db.beginTx(deadline, TimeUnit.MILLISECONDS) : db.beginTx()) {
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
            if (request.counts() != null) {
                try {
                    new Integrity(tx).validate(request);
                } catch (Rejected error) {
                    // Returning without commit rolls back every entry in this package.
                    return Map.of("rejected", error.getMessage());
                }
            }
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
