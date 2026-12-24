-- 002_ai_ji.sql
-- AI姬 v11.3：零审批 · 留痕 · 可逆化 · 受控扫描 · Agent 组织 · 外援 · 沙箱 · 编排 · 对外服务
-- 迁移语义：user_version 26 -> 27。只追加，不改既有表结构，不删不重命名任何列。
-- 全部对象 IF NOT EXISTS，可重复执行。

------------------------------------------------------------------------------
-- 1. 章程（只能由用户主体写入；AI 不得自扩）
------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS charters (
  id TEXT PRIMARY KEY,
  revision INTEGER NOT NULL DEFAULT 1,
  clauses_json TEXT NOT NULL DEFAULT '{}',
  effective_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  expires_at TEXT,
  created_by TEXT NOT NULL CHECK(created_by IN ('user','system')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

------------------------------------------------------------------------------
-- 2. 风险简报 · 决策（只有 act / skip 两态）
------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS risk_briefs (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL,
  level TEXT NOT NULL CHECK(level IN ('L0','L1','L2','L3','L4')),
  reversible_by TEXT NOT NULL CHECK(reversible_by IN ('none','snapshot','quarantine','version_chain','redaction')),
  blast_radius_json TEXT NOT NULL DEFAULT '{}',
  provenance TEXT NOT NULL CHECK(provenance IN ('user','agent','external','memory','skill')),
  injection_signals TEXT NOT NULL DEFAULT '[]',
  contains_secret INTEGER NOT NULL DEFAULT 0 CHECK(contains_secret IN (0,1)),
  paid_only_feature INTEGER NOT NULL DEFAULT 0 CHECK(paid_only_feature IN (0,1)),
  cost_json TEXT NOT NULL DEFAULT '{}',
  advisory_json TEXT NOT NULL DEFAULT '{}',
  external_body_ref TEXT,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS decisions (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  agent TEXT NOT NULL,
  action TEXT NOT NULL,
  targets_json TEXT NOT NULL DEFAULT '[]',
  brief_id TEXT REFERENCES risk_briefs(id),
  outcome TEXT NOT NULL CHECK(outcome IN ('act','skip')),
  plan TEXT,
  reason TEXT,
  gap TEXT,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

-- 决策只增不改：改口会毁掉"为什么这么做"的追溯
CREATE TRIGGER IF NOT EXISTS decisions_no_update
BEFORE UPDATE ON decisions
BEGIN SELECT RAISE(ABORT,'decisions is append-only'); END;

------------------------------------------------------------------------------
-- 3. 留痕三级：事件流 / 人话账本 / 快照与隔离区
------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS event_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  trace_id TEXT NOT NULL,
  task_id TEXT,
  agent TEXT,
  step TEXT NOT NULL,
  action TEXT NOT NULL,
  target_hash TEXT,
  params_hash TEXT,
  result TEXT,
  ms INTEGER,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TRIGGER IF NOT EXISTS event_log_no_update
BEFORE UPDATE ON event_log
BEGIN SELECT RAISE(ABORT,'event_log is append-only'); END;

CREATE TRIGGER IF NOT EXISTS event_log_no_delete
BEFORE DELETE ON event_log
BEGIN SELECT RAISE(ABORT,'event_log is append-only'); END;

CREATE TABLE IF NOT EXISTS task_reports (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL UNIQUE,
  did_json TEXT NOT NULL DEFAULT '[]',
  skipped_json TEXT NOT NULL DEFAULT '[]',
  revert_hint_json TEXT NOT NULL DEFAULT '{}',
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS snapshots (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  path_hash TEXT NOT NULL,
  orig_path TEXT NOT NULL,
  block_index_ref TEXT,
  bytes INTEGER NOT NULL DEFAULT 0,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS quarantine (
  id TEXT PRIMARY KEY,
  task_id TEXT,
  orig_path TEXT NOT NULL,
  size INTEGER NOT NULL DEFAULT 0,
  moved_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  expires_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now','+30 days')),
  state TEXT NOT NULL DEFAULT 'held' CHECK(state IN ('queued','moving','held','restored','purged')),
  progress_bytes INTEGER NOT NULL DEFAULT 0,
  restored_at TEXT
);

CREATE TABLE IF NOT EXISTS version_chain (
  path_hash TEXT NOT NULL,
  rev INTEGER NOT NULL,
  snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
  author_task TEXT,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  PRIMARY KEY(path_hash, rev)
);

------------------------------------------------------------------------------
-- 4. 脱敏映射（只存密文引用，原文不进库）
------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS redaction_maps (
  id TEXT PRIMARY KEY,
  task_id TEXT,
  category TEXT NOT NULL CHECK(category IN ('credential','personal','internal','code')),
  placeholder TEXT NOT NULL,
  cipher_ref TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 1,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  -- 同一任务内一个占位符只能指向一个真值，否则还原必歧义
  UNIQUE(task_id, placeholder)
);

CREATE TABLE IF NOT EXISTS redaction_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT,
  call_id TEXT,
  category TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

------------------------------------------------------------------------------
-- 5. 接管（登录 / 验证码 / 选目录 / 要事实）与红线
------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS takeovers (
  id TEXT PRIMARY KEY,
  task_id TEXT,
  kind TEXT NOT NULL CHECK(kind IN ('login','captcha','pick_dir','fact')),
  state TEXT NOT NULL DEFAULT 'asked' CHECK(state IN ('asked','done','abandoned')),
  asked_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  done_at TEXT
);

CREATE TABLE IF NOT EXISTS redline_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  agent TEXT,
  action TEXT NOT NULL,
  matched_rule TEXT NOT NULL,
  redline_rev INTEGER NOT NULL DEFAULT 1,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TRIGGER IF NOT EXISTS redline_events_no_update
BEFORE UPDATE ON redline_events
BEGIN SELECT RAISE(ABORT,'redline_events is append-only'); END;

------------------------------------------------------------------------------
-- 6. 默认策略与写死上限（随版本发布，不暴露给用户）
------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS default_policies (
  key TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT 'global',
  value_json TEXT NOT NULL,
  revision INTEGER NOT NULL DEFAULT 1,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  PRIMARY KEY(key, scope)
);

------------------------------------------------------------------------------
-- 7. 受控发现扫描
------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS adapter_scan_runs (
  id TEXT PRIMARY KEY,
  task_id TEXT,
  app TEXT NOT NULL,
  mode TEXT NOT NULL CHECK(mode IN ('L0','L1','L2','L3')),
  port_pool TEXT,
  ports_count INTEGER NOT NULL DEFAULT 0,
  hits_json TEXT NOT NULL DEFAULT '[]',
  dur_ms INTEGER NOT NULL DEFAULT 0,
  snapshot_id TEXT REFERENCES snapshots(id),
  limit_hit INTEGER NOT NULL DEFAULT 0 CHECK(limit_hit IN (0,1)),
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS adapter_scan_limits (
  day TEXT PRIMARY KEY,
  count INTEGER NOT NULL DEFAULT 0,
  last_at TEXT
);

------------------------------------------------------------------------------
-- 8. Agent 组织：工作域 · Agent · 配方 · 能力 · 消息 · 预算
------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cells (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  goal TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','idle','archived')),
  charter_rev INTEGER,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  archived_at TEXT
);

CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK(kind IN ('supervisor','cell','service','domain','facet')),
  scope TEXT NOT NULL,
  domain TEXT,
  cell_id TEXT REFERENCES cells(id),
  recipe_rev INTEGER,
  status TEXT NOT NULL DEFAULT 'ready'
    CHECK(status IN ('registering','ready','busy','degraded','sleeping','retired')),
  budget_json TEXT NOT NULL DEFAULT '{}',
  health TEXT NOT NULL DEFAULT 'ok' CHECK(health IN ('ok','slow','unhealthy')),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  retired_at TEXT
);

CREATE TABLE IF NOT EXISTS agent_recipes (
  id TEXT NOT NULL,
  version INTEGER NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('supervisor','cell','service','domain','facet')),
  spec_json TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  PRIMARY KEY(id, version)
);

CREATE TABLE IF NOT EXISTS agent_capability_catalog (
  name TEXT NOT NULL,
  domain TEXT NOT NULL,
  input_schema TEXT NOT NULL DEFAULT '{}',
  output_schema TEXT NOT NULL DEFAULT '{}',
  risk TEXT NOT NULL CHECK(risk IN ('read','write','outbound','desktop','external','sandbox','destructive')),
  idempotent INTEGER NOT NULL DEFAULT 1 CHECK(idempotent IN (0,1)),
  cost_class TEXT NOT NULL DEFAULT 'cheap' CHECK(cost_class IN ('free','cheap','expensive')),
  timeout_ms INTEGER NOT NULL DEFAULT 60000,
  PRIMARY KEY(name, domain)
);

CREATE TABLE IF NOT EXISTS agent_capabilities (
  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  capability TEXT NOT NULL,
  granted_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  PRIMARY KEY(agent_id, capability)
);

CREATE TABLE IF NOT EXISTS agent_messages (
  id TEXT PRIMARY KEY,
  trace_id TEXT NOT NULL,
  correlation_id TEXT,
  from_agent TEXT NOT NULL,
  to_agent TEXT,
  kind TEXT NOT NULL CHECK(kind IN ('intent','result','event','escalate')),
  capability TEXT,
  payload_json TEXT NOT NULL DEFAULT '{}',
  seq INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'delivered'
    CHECK(status IN ('queued','delivered','failed','timeout','orphan')),
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS agent_budget_accounts (
  scope TEXT PRIMARY KEY,
  ms_limit INTEGER NOT NULL DEFAULT 0,
  calls_limit INTEGER NOT NULL DEFAULT 0,
  tokens_limit INTEGER NOT NULL DEFAULT 0,
  external_limit INTEGER NOT NULL DEFAULT 0,
  ms_used INTEGER NOT NULL DEFAULT 0,
  calls_used INTEGER NOT NULL DEFAULT 0,
  tokens_used INTEGER NOT NULL DEFAULT 0,
  external_used INTEGER NOT NULL DEFAULT 0,
  reset_at TEXT
);

------------------------------------------------------------------------------
-- 9. 外援渠道（全部免费网页版与已装客户端，不接付费 API）
------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS external_channels (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('web','desktop')),
  adapter TEXT,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
  status TEXT NOT NULL DEFAULT 'ready'
    CHECK(status IN ('unavailable','probing','ready','busy','rate_limited','needs_user','degraded')),
  score REAL NOT NULL DEFAULT 0,
  last_probe_at TEXT
);

CREATE TABLE IF NOT EXISTS external_sessions (
  id TEXT PRIMARY KEY,
  channel TEXT NOT NULL REFERENCES external_channels(id),
  scope TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  closed_at TEXT
);

CREATE TABLE IF NOT EXISTS external_calls (
  id TEXT PRIMARY KEY,
  task_id TEXT,
  agent TEXT,
  channel TEXT NOT NULL,
  scope TEXT,
  prompt_digest TEXT NOT NULL,
  redacted INTEGER NOT NULL DEFAULT 1 CHECK(redacted IN (0,1)),
  mode TEXT NOT NULL CHECK(mode IN ('node','ax','clipboard','ocr','manual')),
  status TEXT NOT NULL DEFAULT 'running'
    CHECK(status IN ('queued','running','done','failed','timeout','abandoned')),
  ms INTEGER,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS external_results (
  id TEXT PRIMARY KEY,
  call_id TEXT NOT NULL REFERENCES external_calls(id) ON DELETE CASCADE,
  channel TEXT NOT NULL,
  url TEXT,
  mode TEXT NOT NULL CHECK(mode IN ('node','ax','clipboard','ocr','manual')),
  confidence REAL NOT NULL DEFAULT 0,
  consensus INTEGER NOT NULL DEFAULT 0,
  body_ref TEXT,
  bytes INTEGER NOT NULL DEFAULT 0,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS external_usage (
  channel TEXT NOT NULL,
  day TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  errors INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(channel, day)
);

CREATE TABLE IF NOT EXISTS external_adapters (
  id TEXT PRIMARY KEY,
  channel TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  spec_json TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

------------------------------------------------------------------------------
-- 10. 动态沙箱
------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sandbox_runs (
  id TEXT PRIMARY KEY,
  task_id TEXT,
  agent TEXT,
  code_hash TEXT NOT NULL,
  deps_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'preparing'
    CHECK(status IN ('preparing','deriving','installing','running','exporting','destroyed','failed')),
  exit_code INTEGER,
  ms INTEGER,
  started_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  ended_at TEXT,
  destroyed_at TEXT
);

CREATE TABLE IF NOT EXISTS sandbox_quota (
  day TEXT PRIMARY KEY,
  runs INTEGER NOT NULL DEFAULT 0,
  peak_bytes INTEGER NOT NULL DEFAULT 0
);

------------------------------------------------------------------------------
-- 11. 编排
------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS orchestration_runs (
  id TEXT PRIMARY KEY,
  cell_id TEXT REFERENCES cells(id),
  task_id TEXT,
  plan_json TEXT NOT NULL DEFAULT '{}',
  revision INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'planning'
    CHECK(status IN ('planning','requesting','dispatching','executing','aggregating','ready','delivered','failed','cancelled')),
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS orchestration_nodes (
  run_id TEXT NOT NULL REFERENCES orchestration_runs(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL,
  agent_id TEXT,
  role TEXT NOT NULL,
  deps_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK(status IN ('pending','running','done','failed','skipped')),
  PRIMARY KEY(run_id, node_id)
);

CREATE TABLE IF NOT EXISTS facets (
  id TEXT PRIMARY KEY,
  run_id TEXT REFERENCES orchestration_runs(id) ON DELETE CASCADE,
  agent_id TEXT,
  role TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'created'
    CHECK(status IN ('created','prepared','running','waiting_peer','waiting_external','completed','failed','retired')),
  output_ref TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  retired_at TEXT
);

CREATE TABLE IF NOT EXISTS blackboard_entries (
  id TEXT PRIMARY KEY,
  cell_id TEXT NOT NULL,
  key TEXT NOT NULL,
  version INTEGER NOT NULL,
  body_ref TEXT NOT NULL,
  author_agent TEXT,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  UNIQUE(cell_id, key, version)
);

CREATE TABLE IF NOT EXISTS outbound_ledger (
  id TEXT PRIMARY KEY,
  task_id TEXT,
  channel TEXT NOT NULL,
  categories_json TEXT NOT NULL DEFAULT '[]',
  bytes INTEGER NOT NULL DEFAULT 0,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

------------------------------------------------------------------------------
-- 12. 对外服务
------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS service_sessions (
  id TEXT PRIMARY KEY,
  target TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('mcp','http','desktop')),
  status TEXT NOT NULL DEFAULT 'draft'
    CHECK(status IN ('draft','intake','analyzing','review','planning','applying','closed')),
  started_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  closed_at TEXT
);

CREATE TABLE IF NOT EXISTS service_requests (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES service_sessions(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK(kind IN ('diagnose','tune','optimize')),
  payload_ref TEXT,
  status TEXT NOT NULL DEFAULT 'queued'
    CHECK(status IN ('queued','running','done','failed')),
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS service_tokens (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  scope TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS diagnosis_reports (
  id TEXT PRIMARY KEY,
  session_id TEXT REFERENCES service_sessions(id) ON DELETE CASCADE,
  target TEXT NOT NULL,
  scope_json TEXT NOT NULL DEFAULT '{}',
  findings_json TEXT NOT NULL DEFAULT '[]',
  severity TEXT NOT NULL DEFAULT 'info' CHECK(severity IN ('info','warn','error','critical')),
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS remediation_plans (
  id TEXT PRIMARY KEY,
  report_id TEXT REFERENCES diagnosis_reports(id) ON DELETE CASCADE,
  target TEXT NOT NULL,
  phases_json TEXT NOT NULL DEFAULT '[]',
  risk TEXT NOT NULL DEFAULT 'low' CHECK(risk IN ('low','medium','high')),
  rollback_ref TEXT,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

------------------------------------------------------------------------------
-- 12.5 工作域生命周期与交接 · Agent 健康与生命周期 · 子体消息 · 服务材料
------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cell_lifecycle (
  cell_id TEXT PRIMARY KEY REFERENCES cells(id) ON DELETE CASCADE,
  position INTEGER NOT NULL DEFAULT 0,
  archived INTEGER NOT NULL DEFAULT 0 CHECK(archived IN (0,1))
);

CREATE TABLE IF NOT EXISTS cell_handoffs (
  cell_id TEXT NOT NULL REFERENCES cells(id) ON DELETE CASCADE,
  revision INTEGER NOT NULL,
  session_id TEXT,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  PRIMARY KEY(cell_id, revision)
);

CREATE TABLE IF NOT EXISTS agent_health_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('ok','slow','unhealthy')),
  latency_p95_ms INTEGER,
  error_rate REAL,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS agent_lifecycle_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id TEXT NOT NULL,
  from_status TEXT,
  to_status TEXT NOT NULL,
  reason TEXT,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS facet_messages (
  id TEXT PRIMARY KEY,
  facet_id TEXT NOT NULL REFERENCES facets(id) ON DELETE CASCADE,
  trace_id TEXT,
  direction TEXT NOT NULL CHECK(direction IN ('in','out','peer')),
  payload_ref TEXT,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS service_materials (
  id TEXT PRIMARY KEY,
  session_id TEXT REFERENCES service_sessions(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK(kind IN ('config','log','metric','prompt','manifest')),
  digest TEXT NOT NULL,
  bytes INTEGER NOT NULL DEFAULT 0,
  body_ref TEXT,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS tuning_profiles (
  id TEXT PRIMARY KEY,
  session_id TEXT REFERENCES service_sessions(id) ON DELETE CASCADE,
  target TEXT NOT NULL,
  profile_json TEXT NOT NULL DEFAULT '{}',
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

-- 服务包：对外服务的真实交付物（可移植目录，不靠联网）
CREATE TABLE IF NOT EXISTS service_packs (
  id TEXT PRIMARY KEY,
  target TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('diagnose','tune','optimize')),
  version INTEGER NOT NULL DEFAULT 1,
  dir_path TEXT NOT NULL,
  manifest_hash TEXT NOT NULL,
  steps_count INTEGER NOT NULL DEFAULT 0,
  contains_secret INTEGER NOT NULL DEFAULT 0 CHECK(contains_secret IN (0,1)),
  task_id TEXT,
  status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','packaging','ready','delivered','iterating')),
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS service_pack_runs (
  id TEXT PRIMARY KEY,
  pack_id TEXT NOT NULL REFERENCES service_packs(id) ON DELETE CASCADE,
  executor TEXT NOT NULL,
  report_ref TEXT,
  verdict TEXT CHECK(verdict IN ('passed','partial','failed')),
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

-- DSH 用量：预算的唯一依据（外援不计）
CREATE TABLE IF NOT EXISTS dsh_usage (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT,
  agent TEXT,
  model TEXT NOT NULL,
  prompt_tokens INTEGER NOT NULL DEFAULT 0,
  completion_tokens INTEGER NOT NULL DEFAULT 0,
  cost_micro INTEGER NOT NULL DEFAULT 0,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

------------------------------------------------------------------------------
-- 13. 索引
------------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_decisions_task        ON decisions(task_id, at);
CREATE INDEX IF NOT EXISTS idx_decisions_outcome     ON decisions(outcome, at);
CREATE INDEX IF NOT EXISTS idx_event_log_trace       ON event_log(trace_id, id);
CREATE INDEX IF NOT EXISTS idx_event_log_task        ON event_log(task_id, id);
CREATE INDEX IF NOT EXISTS idx_snapshots_task        ON snapshots(task_id, at);
CREATE INDEX IF NOT EXISTS idx_snapshots_path        ON snapshots(path_hash, at);
CREATE INDEX IF NOT EXISTS idx_quarantine_state      ON quarantine(state, expires_at);
CREATE INDEX IF NOT EXISTS idx_version_chain_path    ON version_chain(path_hash, rev);
CREATE INDEX IF NOT EXISTS idx_takeovers_state       ON takeovers(state, kind);
CREATE INDEX IF NOT EXISTS idx_scan_runs_app         ON adapter_scan_runs(app, at);
CREATE INDEX IF NOT EXISTS idx_agents_cell           ON agents(cell_id, status);
CREATE INDEX IF NOT EXISTS idx_agent_messages_trace  ON agent_messages(trace_id, seq);
CREATE INDEX IF NOT EXISTS idx_external_calls_ch     ON external_calls(channel, at);
CREATE INDEX IF NOT EXISTS idx_external_results_call ON external_results(call_id);
CREATE INDEX IF NOT EXISTS idx_sandbox_runs_task     ON sandbox_runs(task_id, started_at);
CREATE INDEX IF NOT EXISTS idx_orch_nodes_run        ON orchestration_nodes(run_id, status);
CREATE INDEX IF NOT EXISTS idx_service_req_session   ON service_requests(session_id, at);

------------------------------------------------------------------------------
-- 14. 审计视图：找出"有写入记录但整任务无任何快照"的情况（应为空集）
------------------------------------------------------------------------------
CREATE VIEW IF NOT EXISTS v_writes_without_snapshot AS
SELECT w.task_id, w.operation
  FROM task_completed_writes w
 WHERE NOT EXISTS (SELECT 1 FROM snapshots s WHERE s.task_id = w.task_id);

------------------------------------------------------------------------------
-- 15. 默认策略种子（与 PRD §5.8 写死项一一对应）
------------------------------------------------------------------------------
INSERT OR IGNORE INTO default_policies(key, scope, value_json) VALUES
  ('formation.default_size',  'global', '3'),
  ('formation.hard_cap',      'global', '12'),
  ('formation.parallelism',   'global', '3'),
  ('task.limit.ms',           'global', '900000'),
  ('task.limit.tool_calls',   'global', '60'),
  ('task.limit.external',     'global', '20'),
  ('task.limit.models_per_hour','global','20'),
  ('scan.port_pool.l2',       'global', '["3000-3999","5000-5999","8000-9999"]'),
  ('scan.limit.ports_per_run','global', '200'),
  ('scan.limit.concurrent',   'global', '8'),
  ('scan.limit.conn_per_sec', 'global', '20'),
  ('scan.limit.timeout_ms',   'global', '200'),
  ('scan.limit.per_task',     'global', '3'),
  ('scan.limit.per_day',      'global', '10'),
  ('retention.event_log_days','global', '90'),
  ('retention.snapshot_days', 'global', '7'),
  ('retention.quarantine_days','global','30'),
  ('retention.external_body_days','global','30'),
  ('takeover.daily_budget',   'global', '1'),
  ('undo.window_ms',          'global', '5000');

------------------------------------------------------------------------------
-- 16. 外援渠道种子（全部免费网页版 / 已装客户端；enabled 由启动探测修正）
------------------------------------------------------------------------------
INSERT OR IGNORE INTO external_channels(id, name, kind, adapter, enabled) VALUES
  ('deepseek','DeepSeek','web','web.deepseek',0),
  ('doubao','豆包','web','web.doubao',0),
  ('kimi','Kimi','web','web.kimi',0),
  ('qwen','通义千问','web','web.qwen',0),
  ('yuanbao','腾讯元宝','web','web.yuanbao',0),
  ('chatgpt','ChatGPT','web','web.chatgpt',0),
  ('gemini','Gemini','web','web.gemini',0),
  ('claude','Claude','web','web.claude',0),
  ('grok','Grok','web','web.grok',0);
