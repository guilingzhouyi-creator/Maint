use serde_json::Value;

pub const TELEMETRY_JSON_SCHEMA_2020_12_STR: &str = r##"{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"https://maint.local/schemas/telemetry-v1.schema.json","title":"Maint Open Telemetry Wire Contracts v1","oneOf":[{"$ref":"#/$defs/MaintTelemetrySnapshotV1"},{"$ref":"#/$defs/TelemetryCloudEventV1"}],"$defs":{"DigestKpisV1":{"type":"object","required":["storageReclaimedGib","lzxSavedGib","memVramReclaimedGib","aiRequests","aiCacheHitPct","aiCostUsd"],"properties":{"storageReclaimedGib":{"type":"number"},"storageDeltaPct":{"type":["number","null"]},"lzxSavedGib":{"type":"number"},"memVramReclaimedGib":{"type":"number"},"avgCopyHitPct":{"type":["number","null"]},"auditHealthyPct":{"type":["number","null"]},"aiRequests":{"type":"integer","minimum":0},"aiCacheHitPct":{"type":"number"},"aiCostUsd":{"type":"number"},"aiCostDeltaPct":{"type":["number","null"]}}},"MaintTelemetrySnapshotV1":{"type":"object","required":["schemaVersion","generatedAtUtc","window","kpis","domains","curves","insights","artifacts"],"properties":{"schemaVersion":{"type":"string","const":"1.0"},"generatedAtUtc":{"type":"string","format":"date-time"},"window":{"type":"object","required":["kind","label","fromUtc","toUtc","prevFromUtc","prevToUtc","durationHours","bucketKind","tzOffsetMinutes","bucketKeys"],"properties":{"kind":{"type":"string"},"label":{"type":"string"},"fromUtc":{"type":"string","format":"date-time"},"toUtc":{"type":"string","format":"date-time"},"prevFromUtc":{"type":"string","format":"date-time"},"prevToUtc":{"type":"string","format":"date-time"},"durationHours":{"type":"number"},"bucketKind":{"type":"string","enum":["hour","day"]},"tzOffsetMinutes":{"type":"integer"},"bucketKeys":{"type":"array","items":{"type":"string"}}}},"kpis":{"$ref":"#/$defs/DigestKpisV1"},"domains":{"type":"object","required":["storageReclaim","memoryFileCache","auditHealth","aiSessions"],"properties":{"storageReclaim":{"type":"object","required":["runs","reclaimedGib","reclaimedPrevGib","byVolumeGib","lzxSavedGib","avgDailyGib","volumeForecasts","topCategories"],"properties":{"runs":{"type":"integer"},"reclaimedGib":{"type":"number"},"reclaimedPrevGib":{"type":"number"},"deltaPct":{"type":["number","null"]},"byVolumeGib":{"type":"object"},"lzxSavedGib":{"type":"number"},"avgDailyGib":{"type":"number"},"pendingSafeGib":{"type":["number","null"]},"volumeForecasts":{"type":"array"},"topCategories":{"type":"array"}}},"memoryFileCache":{"type":"object","required":["samples","activeCopySamples","avgUsedRamGib","maxUsedRamGib","avgCommitPct","minStandbyGib","avgCopyHitPct","p10CopyHitPct","avgSoftHitPct","maxPagesInSec","spikeEvents","memVramReclaimedGib"],"properties":{"samples":{"type":"integer"},"activeCopySamples":{"type":"integer"},"avgUsedRamGib":{"type":["number","null"]},"maxUsedRamGib":{"type":["number","null"]},"avgCommitPct":{"type":["number","null"]},"minStandbyGib":{"type":["number","null"]},"avgCopyHitPct":{"type":["number","null"]},"p10CopyHitPct":{"type":["number","null"]},"avgSoftHitPct":{"type":["number","null"]},"maxPagesInSec":{"type":"number"},"spikeEvents":{"type":"integer"},"memVramReclaimedGib":{"type":"number"}}},"auditHealth":{"type":"object","required":["runs","healthyRuns","healthyRatePct","avgPassRatioPct","latestVerdict","verdictBreakdown"],"properties":{"runs":{"type":"integer"},"healthyRuns":{"type":"integer"},"healthyRatePct":{"type":["number","null"]},"avgPassRatioPct":{"type":["number","null"]},"latestVerdict":{"type":["string","null"]},"verdictBreakdown":{"type":"object"}}},"aiSessions":{"type":"object","required":["dataSource","requests","errorRequests","inTokens","outTokens","cacheReadTokens","reasoningTokens","cacheHitPct","costUsd","prevCostUsd","distilledSessions","totalSessions","sessionsPhysicalGib","topAgents"],"properties":{"dataSource":{"type":"string"},"requests":{"type":"integer"},"errorRequests":{"type":"integer"},"inTokens":{"type":"integer"},"outTokens":{"type":"integer"},"cacheReadTokens":{"type":"integer"},"reasoningTokens":{"type":"integer"},"cacheHitPct":{"type":"number"},"costUsd":{"type":"number"},"prevCostUsd":{"type":"number"},"costDeltaPct":{"type":["number","null"]},"distilledSessions":{"type":"integer"},"totalSessions":{"type":"integer"},"sessionsPhysicalGib":{"type":"number"},"topAgents":{"type":"array"}}}}},"curves":{"type":"array","items":{"type":"object","required":["id","title","domain","metricKind","aggregation","unit","thresholds","points","stats"],"properties":{"id":{"type":"string"},"title":{"type":"string"},"domain":{"type":"string"},"metricKind":{"type":"string"},"aggregation":{"type":"string"},"unit":{"type":"string"},"secondaryUnit":{"type":["string","null"]},"thresholds":{"type":"array","items":{"type":"object","required":["label","value","severity"],"properties":{"label":{"type":"string"},"value":{"type":"number"},"severity":{"type":"string"}}}},"points":{"type":"array","items":{"$ref":"#/$defs/CurvePointV1"}},"stats":{"$ref":"#/$defs/CurveStatsV1"}}}},"insights":{"type":"array","items":{"type":"object","required":["code","severity","message"],"properties":{"code":{"type":"string"},"severity":{"type":"string"},"message":{"type":"string"}}}},"artifacts":{"type":"object","required":["json","openmetrics","otlpJson","historyJsonl"],"properties":{"json":{"type":"string"},"openmetrics":{"type":"string"},"otlpJson":{"type":"string"},"historyJsonl":{"type":"string"}}}}},"CurvePointV1":{"type":"object","required":["bucket","label","value"],"properties":{"bucket":{"type":"string"},"label":{"type":"string"},"value":{"type":["number","null"]},"prevValue":{"type":["number","null"]},"secondary":{"type":["number","null"]},"min":{"type":["number","null"]},"max":{"type":["number","null"]}}},"CurveStatsV1":{"type":"object","properties":{"min":{"type":["number","null"]},"max":{"type":["number","null"]},"mean":{"type":["number","null"]},"latest":{"type":["number","null"]},"total":{"type":["number","null"]},"prevTotal":{"type":["number","null"]},"prevMean":{"type":["number","null"]},"deltaPctVsPrev":{"type":["number","null"]}}},"OpenBusDiscoveryV1":{"type":"object","required":["ok","schemaVersion","maintHome","outDir","enabled","protocols","auth","routes","mcpResources","cloudEventTypes","enableHint"],"properties":{"ok":{"type":"boolean"},"schemaVersion":{"type":"string"},"maintHome":{"type":"string"},"outDir":{"type":"string"},"enabled":{"type":"boolean"},"sseEnabled":{"type":"boolean"},"namedPipeEnabled":{"type":"boolean"},"endpoint":{"type":["string","null"]},"configuredEndpoint":{"type":"string"},"pipeName":{"type":["string","null"]},"configuredPipeName":{"type":"string"},"latestSeq":{"type":"integer","minimum":0},"protocols":{"type":"array","items":{"type":"string"}},"auth":{"type":"object"},"routes":{"type":"object"},"mcpResources":{"type":"array","items":{"type":"string"}},"cloudEventTypes":{"type":"array","items":{"type":"string"}},"enableHint":{"type":"string"}}},"TelemetryCloudEventDataV1":{"type":"object","required":["windowKind","windowLabel","kpis","seriesIds","deltaHighlights"],"properties":{"windowKind":{"type":"string"},"windowLabel":{"type":"string"},"kpis":{"$ref":"#/$defs/DigestKpisV1"},"seriesIds":{"type":"array","items":{"type":"string"}},"deltaHighlights":{"type":"array","items":{"type":"string"}}}},"TelemetryCloudEventV1":{"type":"object","required":["specversion","id","source","type","subject","time","datacontenttype","dataschema","maintseq","data"],"properties":{"specversion":{"type":"string","const":"1.0"},"id":{"type":"string"},"source":{"type":"string","format":"uri-reference"},"type":{"type":"string"},"subject":{"type":"string"},"time":{"type":"string","format":"date-time"},"datacontenttype":{"type":"string","const":"application/json"},"dataschema":{"type":"string","format":"uri"},"maintseq":{"type":"integer","minimum":1},"data":{"$ref":"#/$defs/TelemetryCloudEventDataV1"}}},"LogHealthV1":{"type":"object","required":["totalStorageMb","budgetMb","budgetUsedPct","centralJsonlBytes","pendingCompressFiles","thirdPartyStorageMb","thirdPartyLogFiles","runtimeMetrics"],"properties":{"totalStorageMb":{"type":"number"},"budgetMb":{"type":"number"},"budgetUsedPct":{"type":"number"},"centralJsonlBytes":{"type":"integer"},"pendingCompressFiles":{"type":"integer"},"thirdPartyStorageMb":{"type":"number"},"thirdPartyLogFiles":{"type":"integer"},"runtimeMetrics":{"type":"object","required":["written","componentWrites","suppressedStorm","droppedLockTimeout","ioErrors","asyncRingDropped","rotations","compressionErrors","redactedHits","winEventWrites"]}}}}}"##;

/// Zero-DOM-allocation `&'static RawValue` view of the telemetry Draft 2020-12 JSON Schema.
#[must_use]
pub fn telemetry_json_schema_2020_12_raw() -> Option<&'static serde_json::value::RawValue> {
    static SCHEMA_RAW: std::sync::OnceLock<Option<&'static serde_json::value::RawValue>> =
        std::sync::OnceLock::new();
    *SCHEMA_RAW.get_or_init(|| {
        maint_core::from_json_bytes(TELEMETRY_JSON_SCHEMA_2020_12_STR.as_bytes()).ok()
    })
}

/// Emit a JSON Schema Draft 2020-12 contract describing `MaintTelemetrySnapshotV1` and CloudEvents v1.0.2 push frames.
#[must_use]
#[inline(never)]
pub fn build_telemetry_json_schema_2020_12() -> Value {
    maint_core::from_json_bytes(TELEMETRY_JSON_SCHEMA_2020_12_STR.as_bytes()).unwrap_or(Value::Null)
}

fn yaml_endpoint(value: &str) -> String {
    value
        .replace(
            |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'),
            " ",
        )
        .replace('\'', "''")
}

/// Emit an OS-neutral AsyncAPI 3.1.0 contract modeling ONLY asynchronous event streams (telemetry SSE and local IPC streams).
#[must_use]
pub fn build_telemetry_asyncapi_3_1_with(http_host: &str, ipc_endpoint: &str) -> String {
    let clean_host = http_host
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    let eff_host_owned;
    let eff_host = if clean_host.is_empty() {
        eff_host_owned = format!(
            "{}:{}",
            maint_core::config::DEFAULT_DIGEST_SSE_BIND,
            maint_core::config::DEFAULT_DIGEST_SSE_PORT
        );
        eff_host_owned.as_str()
    } else {
        clean_host
    };
    let clean_ipc = ipc_endpoint.trim();
    let eff_ipc = if clean_ipc.is_empty() {
        maint_core::config::catalog::default_digest_ipc_endpoint()
    } else {
        clean_ipc
    };
    // YAML single-quoted scalars preserve paths and IPv6 literals. Keep each
    // endpoint on one line even when supplied by a caller outside the daemon.
    let eff_host = yaml_endpoint(eff_host);
    let eff_ipc = yaml_endpoint(eff_ipc);
    let event_types_yaml: String = maint_core::open_bus::OPEN_BUS_CLOUD_EVENT_TYPES
        .iter()
        .map(|ev| format!("        - {ev}"))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "asyncapi: '3.1.0'
info:
  title: Maint Headless Telemetry Event Streams
  version: '{}'
  description: OS-neutral asynchronous CloudEvents v1.0.2 event streams, telemetry SSE, and local IPC push streams.
servers:
  loopbackSse:
    host: '{eff_host}'
    protocol: http
    security:
      - $ref: '#/components/securitySchemes/bearerAuth'
  localIpc:
    host: '{eff_ipc}'
    protocol: ipc
channels:
  telemetryPushSse:
    address: /v1/telemetry/stream
    x-resume-header: Last-Event-ID
    x-resume-param: lastEventId
    x-type-filter: {{ name: types, match: exact, maxItems: {max_filters}, maxLength: {max_bytes} }}
    servers:
      - $ref: '#/servers/loopbackSse'
    messages:
      telemetryCloudEventSse:
        $ref: '#/components/messages/TelemetryCloudEventSseV1'
  localIpcStream:
    address: '{eff_ipc}'
    servers:
      - $ref: '#/servers/localIpc'
    messages:
      cloudEventNdjson:
        $ref: '#/components/messages/TelemetryCloudEventV1'
      ipcStreamReply:
        $ref: '#/components/messages/IpcStreamReplyV1'
      ipcStreamControl:
        $ref: '#/components/messages/IpcStreamControlV1'
operations:
  receiveTelemetrySse:
    action: receive
    channel:
      $ref: '#/channels/telemetryPushSse'
  receiveLocalIpcStream:
    action: receive
    channel:
      $ref: '#/channels/localIpcStream'
    messages:
      - $ref: '#/channels/localIpcStream/messages/cloudEventNdjson'
      - $ref: '#/channels/localIpcStream/messages/ipcStreamReply'
  sendLocalIpcControl:
    action: send
    channel:
      $ref: '#/channels/localIpcStream'
    messages:
      - $ref: '#/channels/localIpcStream/messages/ipcStreamControl'
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
      description: Per-boot bearer token stored in the configured out_dir state token file
  messages:
    TelemetryCloudEventV1:
      contentType: application/cloudevents+json
      x-cloudEventTypes:
{event_types_yaml}
      payload:
        $ref: '#/components/schemas/TelemetryCloudEventV1'
    TelemetryCloudEventSseV1:
      contentType: text/event-stream
      payload:
        $ref: '#/components/schemas/TelemetryCloudEventV1'
    IpcStreamReplyV1:
      contentType: application/x-ndjson
      payload:
        $ref: '#/components/schemas/IpcStreamReplyV1'
    IpcStreamControlV1:
      contentType: application/x-ndjson
      payload:
        $ref: '#/components/schemas/IpcStreamControlV1'
  schemas:
    DigestKpisV1:
      type: object
      required: [storageReclaimedGib, lzxSavedGib, memVramReclaimedGib, aiRequests, aiCacheHitPct, aiCostUsd]
      properties:
        storageReclaimedGib: {{ type: number }}
        storageDeltaPct: {{ type: [number, 'null'] }}
        lzxSavedGib: {{ type: number }}
        memVramReclaimedGib: {{ type: number }}
        avgCopyHitPct: {{ type: [number, 'null'] }}
        auditHealthyPct: {{ type: [number, 'null'] }}
        aiRequests: {{ type: integer, minimum: 0 }}
        aiCacheHitPct: {{ type: number }}
        aiCostUsd: {{ type: number }}
        aiCostDeltaPct: {{ type: [number, 'null'] }}
    TelemetryCloudEventDataV1:
      type: object
      required: [windowKind, windowLabel, kpis, seriesIds, deltaHighlights]
      properties:
        windowKind: {{ type: string }}
        windowLabel: {{ type: string }}
        kpis:
          $ref: '#/components/schemas/DigestKpisV1'
        seriesIds:
          type: array
          items: {{ type: string }}
        deltaHighlights:
          type: array
          items: {{ type: string }}
    TelemetryCloudEventV1:
      type: object
      required: [specversion, id, source, type, subject, time, datacontenttype, dataschema, maintseq, data]
      properties:
        specversion: {{ type: string, const: '1.0' }}
        id: {{ type: string }}
        source: {{ type: string, format: uri-reference }}
        type: {{ type: string }}
        subject: {{ type: string }}
        time: {{ type: string, format: date-time }}
        datacontenttype: {{ type: string, const: application/json }}
        dataschema: {{ type: string, format: uri }}
        maintseq: {{ type: integer, minimum: 1 }}
        data:
          $ref: '#/components/schemas/TelemetryCloudEventDataV1'
    IpcStreamControlV1:
      type: object
      required: [op]
      properties:
        op: {{ type: string, enum: [ping, subscribe, replay, query] }}
        schema: {{ type: string, const: '{control_schema}' }}
        traceId: {{ type: string }}
        since: {{ type: integer, minimum: 0 }}
        limit: {{ type: integer, minimum: 1, maximum: {max_items}, default: {batch} }}
        types:
          type: array
          uniqueItems: true
          maxItems: {max_filters}
          items: {{ type: string, maxLength: {max_bytes}, pattern: '^[a-zA-Z0-9._-]+$' }}
        target: {{ type: string }}
    IpcStreamReplyV1:
      type: object
      required: [schema, op, ok, ts]
      properties:
        schema: {{ type: string, const: '{control_schema}' }}
        op: {{ type: string, enum: [pong, subscribed, replayed, queryResult, error] }}
        ok: {{ type: boolean }}
        ts: {{ type: string, format: date-time }}
        lastSeq: {{ type: integer, minimum: 0 }}
        latestSeq: {{ type: integer, minimum: 0 }}
",
        env!("CARGO_PKG_VERSION"),
        max_items=maint_core::open_bus::ipc::MAX_REPLAY_ITEMS,
        batch=maint_core::open_bus::TELEMETRY_PAGE_SIZE,
        max_filters=maint_core::open_bus::MAX_EVENT_FILTERS,
        max_bytes=maint_core::open_bus::MAX_EVENT_TYPE_BYTES,
        control_schema=maint_core::open_bus::ipc::CONTROL_SCHEMA
    )
}

/// Emit an OS-neutral AsyncAPI 3.1.0 contract using configured defaults for host and IPC endpoint.
#[must_use]
pub fn build_telemetry_asyncapi_3_1() -> String {
    let default_host = format!(
        "{}:{}",
        maint_core::config::DEFAULT_DIGEST_SSE_BIND,
        maint_core::config::DEFAULT_DIGEST_SSE_PORT
    );
    build_telemetry_asyncapi_3_1_with(
        &default_host,
        maint_core::config::catalog::default_digest_ipc_endpoint(),
    )
}
