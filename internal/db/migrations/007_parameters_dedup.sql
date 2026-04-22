-- Remove duplicate parameter rows that may have accumulated before the UNIQUE
-- index existed. Keep the oldest ID per (workspace_id, url, name, param_type).
DELETE FROM parameters WHERE id NOT IN (
    SELECT MIN(id) FROM parameters
    GROUP BY workspace_id, url, name, param_type
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_parameters_dedup
    ON parameters(workspace_id, url, name, param_type);
