
-- Only expand candidate roots for this requirement. Unknown bounds remain
-- possible counterevidence, never sufficient proof. All windows are [lo,hi).
WITH RECURSIVE window_at AS (
    SELECT $5::text::timestamptz AS lo,
           coalesce($6::text::timestamptz, $5::text::timestamptz + interval '1 second') AS hi
), bounds AS NOT MATERIALIZED (
    SELECT src, dst, kind, id, (doc->>'version')::bigint AS version,
           doc#>'{valid_time,from}' AS starts, doc#>'{valid_time,to}' AS ends
    FROM relations
    WHERE doc->>'access'=$1 AND (doc->>'at')::integer <= $2
      AND doc->>'state'='approved' AND doc->>'scope'='D0'
      AND kind IN ('instance_of','subclass_of','subproperty_of')
), edges AS NOT MATERIALIZED (
    SELECT src, dst, kind, id, version,
           ((starts <> 'null' AND ((starts->>'to')::timestamptz - interval '1 second' <= lo) IS NOT TRUE)
            OR (ends <> 'null' AND ((ends->>'from')::timestamptz >= hi) IS NOT TRUE)) AS uncertain
    FROM bounds CROSS JOIN window_at
    WHERE ((starts->>'from')::timestamptz >= hi) IS NOT TRUE
      AND ((ends->>'to')::timestamptz - interval '1 second' <= lo) IS NOT TRUE
), reach(src, dst, family, path, versions, visited, uncertain) AS (
    SELECT src, dst, CASE WHEN kind='subproperty_of' THEN 'predicate' ELSE 'class' END,
           ARRAY[id], ARRAY[version], ARRAY[src,dst], uncertain
    FROM edges WHERE src=ANY($4::text[])
    UNION ALL
    SELECT r.src, e.dst, r.family, r.path || e.id, r.versions || e.version,
           r.visited || e.dst, r.uncertain OR e.uncertain
    FROM reach r JOIN edges e ON e.src=r.dst
    WHERE cardinality(r.path) <= $3 AND NOT (e.dst=ANY(r.visited))
      AND e.kind=CASE WHEN r.family='predicate' THEN 'subproperty_of' ELSE 'subclass_of' END
), answers AS (
    SELECT DISTINCT ON (family,src,dst) family,src,dst,path,versions,uncertain
    FROM reach WHERE cardinality(path) <= $3
    ORDER BY family,src,dst,uncertain,cardinality(path),path
)
SELECT * FROM answers
UNION ALL
-- A NULL destination marks an unfinished traversal for this root and family.
-- No endpoint, edge or version beyond the limit can become proof.
SELECT DISTINCT family,src,NULL::text,NULL::text[],NULL::bigint[],false
FROM reach WHERE cardinality(path)>$3
