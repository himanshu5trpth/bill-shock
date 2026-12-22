-- Repaired BigQuery query: explicit columns, partition predicate, and LIMIT
SELECT event_id, user_id, event_type, created_at
FROM `prod_analytics.raw_events`
WHERE _PARTITIONDATE >= DATE_SUB(CURRENT_DATE(), INTERVAL 7 DAY)
LIMIT 1000;
