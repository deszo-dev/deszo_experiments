SELECT a.doc, o.doc, e.doc, v.doc, s.doc
FROM assertions a
JOIN observations o ON o.assertion=a.id
JOIN evidence e ON e.id=o.evidence_id
JOIN versions v ON v.id=e.version_id
JOIN sources s ON s.id=v.source
WHERE a.subject=$1 AND a.doc#>>'{body,access_scope}'=$2 AND s.doc->>'access'=$2
  AND (a.doc->>'at')::integer <= $3 AND (o.doc->>'at')::integer <= $3
  AND NOT EXISTS (
      SELECT FROM events x WHERE x.assertion=a.id AND (x.doc->>'at')::integer <= $3
      AND x.doc->>'access'=$2 AND (x.doc->>'kind'='retracted' OR (x.doc->>'effective')::timestamptz < to_timestamp($4::bigint))
  )
ORDER BY a.id,o.doc->>'check_id'
