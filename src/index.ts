// Public entry point for hyper-pg core.
// Zero imports from @hyperts/threads, @hyperts/di, or @hyperts/schema (pay only for what you reach).

export {
  PgError,
  PgConnectionError,
  PgProtocolError,
  PgTimeoutError,
  PgDatabaseError,
  PgSchemaError,
  PG_ERR_CONNECT_FAILED,
  PG_ERR_CONNECTION_DROPPED,
  PG_ERR_TLS_FAILED,
  PG_ERR_AUTH_FAILED,
  PG_ERR_CLOSED,
  PG_ERR_INVALID_CONFIG,
  PG_ERR_NO_MATCHING_HOST,
  PG_ERR_INVALID_MESSAGE,
  PG_ERR_MALFORMED_VALUE,
  PG_ERR_MAX_MESSAGE_SIZE,
  PG_ERR_INT8_OVERFLOW,
  PG_ERR_UNEXPECTED_STATE,
  PG_ERR_CONNECT_TIMEOUT,
  PG_ERR_QUERY_TIMEOUT,
  PG_ERR_ACQUIRE_TIMEOUT,
  PG_ERR_QUERY_CANCELED,
  PG_ERR_DATABASE,
  PG_ERR_INTEGRITY_CONSTRAINT,
  PG_ERR_SERIALIZATION_OR_DEADLOCK,
  PG_ERR_DB_CANCELED,
  PG_ERR_SYNTAX_OR_ACCESS,
  PG_ERR_FATAL,
  PG_ERR_CACHED_PLAN_INVALIDATED,
  PG_ERR_SCHEMA_ENCODE,
  PG_ERR_SCHEMA_DECODE,
  PG_ERR_SCHEMA_ROW_COUNT,
  parseDiagnosticFields,
  classifyDatabaseErrorCode,
} from './errors.ts'
export type { PgDiagnosticFields, Utf8Decoder } from './errors.ts'

export { quoteIdentifier, validateNoNul } from './ident.ts'

export {
  parseConnectionUrl,
  resolveClientConfig,
  resolvePoolConfig,
} from './config.ts'
export type {
  ChannelBindingMode,
  ParsedConnectionUrl,
  PgClientConfig,
  PgHostEndpoint,
  PgPoolConfig,
  PreparedStatementsConfig,
  ResetOnRelease,
  ResolvedClientConfig,
  ResolvedPoolConfig,
  SslConfig,
  SslNegotiation,
  SslTlsOptions,
  TargetSessionAttrs,
  TimestamptzMode,
} from './config.ts'

export {
  OID_BOOL,
  OID_BYTEA,
  OID_CHAR,
  OID_NAME,
  OID_INT8,
  OID_INT2,
  OID_INT4,
  OID_TEXT,
  OID_OID,
  OID_JSON,
  OID_CIDR,
  OID_FLOAT4,
  OID_FLOAT8,
  OID_INET,
  OID_BPCHAR,
  OID_VARCHAR,
  OID_DATE,
  OID_TIME,
  OID_TIMESTAMP,
  OID_TIMESTAMPTZ,
  OID_INTERVAL,
  OID_TIMETZ,
  OID_NUMERIC,
  OID_UUID,
  OID_JSONB,
  OID_BOOL_ARRAY,
  OID_BYTEA_ARRAY,
  OID_INT2_ARRAY,
  OID_INT4_ARRAY,
  OID_TEXT_ARRAY,
  OID_VARCHAR_ARRAY,
  OID_BPCHAR_ARRAY,
  OID_INT8_ARRAY,
  OID_FLOAT4_ARRAY,
  OID_FLOAT8_ARRAY,
  OID_OID_ARRAY,
  OID_JSON_ARRAY,
  OID_NUMERIC_ARRAY,
  OID_UUID_ARRAY,
  OID_DATE_ARRAY,
  OID_TIME_ARRAY,
  OID_TIMESTAMP_ARRAY,
  OID_TIMESTAMPTZ_ARRAY,
  OID_INTERVAL_ARRAY,
  OID_TIMETZ_ARRAY,
  OID_INET_ARRAY,
  OID_CIDR_ARRAY,
  OID_JSONB_ARRAY,
  elementOidOfArray,
  arrayOidOfElement,
} from './types/oids.ts'

export {
  createPgHelpers,
  pgInt2,
  pgInt4,
  pgInt8,
  pgFloat4,
  pgFloat8,
  pgBool,
  pgText,
  pgNumeric,
  pgJson,
  pgJsonb,
  pgUuid,
  pgBytea,
  pgDate,
  pgTimestamp,
  pgTimestamptz,
  pgInterval,
  pgArray,
  pgCustom,
} from './types/values.ts'
export type {
  PgInterval,
  PgParam,
  PgScalarValue,
  PgTimestampValue,
  PgTypedParam,
  PgValue,
} from './types/values.ts'

export { TypeRegistry } from './types/registry.ts'
export type { TypeCodec, TypeRegistryOptions } from './types/registry.ts'

export { PgClient, parseCommandCompleteTag } from './client/client.ts'
export type {
  AcquiredExclusiveSession,
  ErrorListener,
  NoticeListener,
  NotificationEvent,
  NotificationListener,
  PgExclusiveSession,
  PgRow,
  PgRowMode,
  PipelineItem,
  PipelineItemResult,
  PreparedStatement,
  QueryOptions,
  QueryResult,
  SimpleQueryResult,
} from './client/types.ts'

export {
  PgTransaction,
  buildBeginSql,
  isRetryableTxError,
  runTransaction,
  runTransactionWithRetry,
} from './features/transaction.ts'
export type {
  IsolationLevel,
  TransactionOptions,
  TransactionRetryOptions,
} from './features/transaction.ts'

export { PgCursor, openCursor } from './features/cursor.ts'
export type { CursorOptions } from './features/cursor.ts'

export { CopyStream, copyIn, copyInOnSession, copyOut, copyOutOnSession } from './features/copy.ts'
export type { CopyInOptions, CopyInResult, CopyOutOptions } from './features/copy.ts'

export { PgListener } from './features/listener.ts'
export type {
  ListenerEvent,
  ListenerOverflowPolicy,
  PgListenerConfig,
} from './features/listener.ts'

export { connectWithHa, verifySessionAttrs } from './pool/ha.ts'
export type { HostConnector } from './pool/ha.ts'

export { PgPool } from './pool/pool.ts'
export type {
  AcquireOptions,
  PgPoolInternalHooks,
  PoolStats,
  PooledClient,
} from './pool/pool.ts'

export { WireWriteCursor } from './wire/encoder.ts'

export type {
  BackendMessage,
  PgFieldDescription,
  PgFormatCode,
  PgTxStatus,
} from './wire/messages.ts'

export { createPgSqlDriver, createHyperSqlCompatClient } from './sql-driver.ts'
export type {
  HyperSqlCompatClient,
  HyperSqlCompatQueryConfig,
  HyperSqlCompatQueryResult,
  PgSqlDriver,
  PgSqlExecResult,
} from './sql-driver.ts'

