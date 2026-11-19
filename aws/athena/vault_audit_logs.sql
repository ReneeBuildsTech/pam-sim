-- vault_audit_logs: Vault audit events shipped by audit-ship/ship_vault_audit.py
--
-- Mirrors the existing okta_siem_logs table in the same Glue database
-- (okta_siem_db): external table, OpenX JSON SerDe, Hive-style year/month/day
-- partitions resolved by partition projection (no crawler, no MSCK REPAIR).
--
-- Placeholder: replace <BUCKET> (twice) with the shared data-lake bucket name
-- before running. Read it from the okta table at run time rather than copying
-- it into a file:
--   aws glue get-table --database-name okta_siem_db --name okta_siem_logs \
--     --query 'Table.StorageDescriptor.Location' --output text
--
-- Object layout written by the shipper:
--   s3://<BUCKET>/source=pam-sim/year=YYYY/month=MM/day=DD/vault-audit-<first>-<last>.json
-- Partition values come from the UTC day of each event's "time" field.
--
-- Column notes:
--   * Reserved-looking names (time, type, error, ...) are backtick-quoted.
--   * "time" is kept as a string. Vault writes RFC 3339 with up to nine
--     fractional digits, which Athena timestamp parsing does not accept
--     directly. Use from_iso8601_timestamp(substr(time, 1, 23) || 'Z') or
--     similar when a timestamp is needed.
--   * Free-form payloads (request.data, request.headers, response.data,
--     response.secret, response.auth, auth.metadata) vary per call, so they are
--     declared string. Read them with json_extract_scalar / json_extract.
--     Vault HMACs sensitive values by default; the shipper also refuses to
--     upload anything that hits the local denylist.

CREATE EXTERNAL TABLE IF NOT EXISTS okta_siem_db.vault_audit_logs (
  `time` string,
  `type` string,
  `auth` struct<
    accessor:string,
    client_token:string,
    display_name:string,
    entity_id:string,
    policies:array<string>,
    token_policies:array<string>,
    identity_policies:array<string>,
    policy_results:struct<
      allowed:boolean,
      granting_policies:array<struct<
        type:string,
        name:string,
        namespace_id:string,
        namespace_path:string
      >>
    >,
    token_issue_time:string,
    token_ttl:bigint,
    token_type:string,
    metadata:string
  >,
  `request` struct<
    id:string,
    client_id:string,
    client_token:string,
    client_token_accessor:string,
    operation:string,
    mount_point:string,
    mount_type:string,
    mount_class:string,
    mount_accessor:string,
    mount_running_version:string,
    namespace:struct<id:string,path:string>,
    path:string,
    request_uri:string,
    remote_address:string,
    remote_port:int,
    wrap_ttl:bigint,
    headers:string,
    data:string
  >,
  `response` struct<
    mount_point:string,
    mount_type:string,
    mount_class:string,
    mount_accessor:string,
    mount_running_plugin_version:string,
    redirect:string,
    wrap_info:struct<
      accessor:string,
      creation_path:string,
      creation_time:string,
      token:string,
      ttl:bigint,
      wrapped_accessor:string
    >,
    warnings:array<string>,
    auth:string,
    secret:string,
    data:string
  >,
  `error` string
)
PARTITIONED BY (
  year int,
  month int,
  day int
)
ROW FORMAT SERDE 'org.openx.data.jsonserde.JsonSerDe'
STORED AS INPUTFORMAT 'org.apache.hadoop.mapred.TextInputFormat'
OUTPUTFORMAT 'org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat'
LOCATION 's3://<BUCKET>/source=pam-sim/'
TBLPROPERTIES (
  'classification' = 'json',
  'projection.enabled' = 'true',
  'projection.year.type' = 'integer',
  'projection.year.range' = '2026,2030',
  'projection.month.type' = 'integer',
  'projection.month.range' = '1,12',
  'projection.month.digits' = '2',
  'projection.day.type' = 'integer',
  'projection.day.range' = '1,31',
  'projection.day.digits' = '2',
  'storage.location.template' = 's3://<BUCKET>/source=pam-sim/year=${year}/month=${month}/day=${day}/'
);
