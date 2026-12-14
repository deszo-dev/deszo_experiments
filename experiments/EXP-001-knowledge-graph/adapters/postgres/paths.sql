-- The terminal row one edge beyond the budget is a truncation marker only.
WITH RECURSIVE edges AS MATERIALIZED (
    SELECT src, dst, kind, id
    FROM relations
    WHERE doc->>'access'=$1 AND (doc->>'at')::integer <= $2
      AND doc->>'state'='approved' AND doc->>'scope'='D0'
      AND kind IN ('instance_of','subclass_of','subproperty_of')
), reach(src, dst, family, path, visited) AS (
    SELECT src, dst, CASE WHEN kind='subproperty_of' THEN 'predicate' ELSE 'class' END,
           ARRAY[id], ARRAY[src,dst]
    FROM edges
    UNION ALL
    SELECT r.src, e.dst, r.family, r.path || e.id, r.visited || e.dst
    FROM reach r JOIN edges e ON e.src=r.dst
    WHERE cardinality(r.path) <= $3 AND NOT (e.dst=ANY(r.visited))
      AND e.kind=CASE WHEN r.family='predicate' THEN 'subproperty_of' ELSE 'subclass_of' END
)
SELECT DISTINCT ON (family,src,dst) family,src,dst,path
FROM reach ORDER BY family,src,dst,cardinality(path),path
