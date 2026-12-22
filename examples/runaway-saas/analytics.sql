-- Defective BigQuery dashboard refresh: full table scan, every column, zero limit
SELECT *
FROM `prod_analytics.raw_events`;
