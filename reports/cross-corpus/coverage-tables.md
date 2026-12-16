# Cross-corpus ontology coverage tables (computed)

Computed by `tools/cross_corpus_tables.py` from the committed artifacts of record — `reports/cross-corpus/attack-surface.md` (the rendered union report), the five interchange fixtures of record, the union consumer document, the six per-target ledgers. Nothing here is asserted in prose; every cell is read from those files and re-checked on the way in (a disagreement is an error, not a printed number).

## Run fingerprint (the union report's own header)

- interchange: mitred.interchange.v1 (270 nodes, 221 edges) — MAP-RENDERER union builder (tools/cross_corpus_union.py, 2026-12-16) — the five committed cross-repo fixtures merged with their documented ext: merge keys (fixtures/interchange/cross-repo/README.md): directus-rs.json + theDAF.json + thesix.json + economic-prv.json + ../mitred-self.json = 270 nodes, 221 edges; ext: anchors remapped to their owning nodes (ext:thesix -> crate:thesix, ext:daf-core -> crate:daf-core) and the placeholder ext: nodes dropped; every node's basis/source rides its originating fixture verbatim — no rows invented, no edges added beyond the committed five
- findings: mitred.findings.v1 (19 findings, 0 tested-by edges) — MAP-RENDERER union of the six per-target ingest-findings emissions (tools/cross_corpus_union.py, 2026-12-16; the per-target in-runs ran with --interchange reports/cross-corpus/union-interchange.json — mitred-serve: 3 finding(s), 0 tested-by row(s); directus-rs-fork: 14 finding(s), 0 tested-by row(s); directus-rs-engine: 2 finding(s), 0 tested-by row(s); theDAF: 0 finding(s), 0 tested-by row(s); theSix: 0 finding(s), 0 tested-by row(s); economic-prv: 0 finding(s), 0 tested-by row(s) — findings concatenated in fixed target order (mitred-serve, directus-rs-fork, directus-rs-engine, theDAF, theSix, economic-prv), no ids renamed, no rows dropped
- catalog: 867 techniques / 15 tactics / 44 mitigations / 0 patterns / 0 weaknesses / 149 defenses
- mapping: assignment cost 476.0000, 597 technique(s) unmapped — matchgorithm mapping (seed 42, stamp 13679457532755275413)

## directus-rs

- surfaces of record: 102 (fixture: `fixtures/interchange/cross-repo/directus-rs.json`)
- heatmap vector (mitred.heatmap.v1, per technique: covered 1.0 / mitigated 0.5 / uncovered 0.0): test-covered 0, mitigated 60, uncovered 42
- aggregate heat (mean over the repo's surfaces, the contract aggregate): 0.2941
- D3FEND defenses mapped (74 defense ids, the report's joint-defense lines): d3f:ApplicationConfigurationHardening, d3f:ApplicationProtocolCommandAnalysis, d3f:AssetVulnerabilityEnumeration, d3f:CertificateAnalysis, d3f:Client-serverPayloadProfiling, d3f:ConfigurationInventory, d3f:ConnectionAttemptAnalysis, d3f:ContentFiltering, d3f:ContentModification, d3f:ContentQuarantine, d3f:DNSAllowlisting, d3f:DNSDenylisting, d3f:DNSTrafficAnalysis, d3f:DataInventory, d3f:DatabaseQueryStringAnalysis, d3f:DecoyFile, d3f:DisableRemoteAccess, d3f:DiskEncryption, d3f:DynamicAnalysis, d3f:EmailFiltering, d3f:EmailRemoval, d3f:EmulatedFileAnalysis, d3f:EndpointHealthBeacon, d3f:ExecutableAllowlisting, d3f:ExecutableDenylisting, d3f:FileAnalysis, d3f:FileCarving, d3f:FileEncryption, d3f:FileEviction, d3f:FileFormatVerification, d3f:FileIntegrityMonitoring, d3f:ForwardResolutionDomainDenylisting, d3f:HardwareComponentInventory, d3f:HomoglyphDetection, d3f:IdentifierActivityAnalysis, d3f:InboundSessionVolumeAnalysis, d3f:InboundTrafficFiltering, d3f:LocalFilePermissions, d3f:LogicalLinkMapping, d3f:NetworkNodeInventory, d3f:NetworkTrafficCommunityDeviation, d3f:NetworkTrafficFiltering, d3f:NetworkTrafficSignatureAnalysis, d3f:OutboundTrafficFiltering, d3f:PerHostDownload-UploadRatioAnalysis, d3f:PhysicalLinkMapping, d3f:ProcessSegmentExecutionPrevention, d3f:ProtocolMetadataAnomalyDetection, d3f:RadiationHardening, d3f:RelayPatternAnalysis, d3f:RemoteFileAccessMediation, d3f:RemoteTerminalSessionDetection, d3f:RestoreConfiguration, d3f:RestoreDatabase, d3f:RestoreEmail, d3f:RestoreFile, d3f:RestoreNetworkAccess, d3f:RestoreSoftware, d3f:ReverseResolutionIPDenylisting, d3f:SegmentAddressOffsetRandomization, d3f:SenderMTAReputationAnalysis, d3f:SenderReputationAnalysis, d3f:ServiceBinaryVerification, d3f:SessionTermination, d3f:SoftwareInventory, d3f:SoftwareUpdate, d3f:SystemConfigurationPermissions, d3f:SystemFileAnalysis, d3f:SystemInitConfigAnalysis, d3f:SystemVulnerabilityAssessment, d3f:URLAnalysis, d3f:URLReputationAnalysis, d3f:UserGeolocationLogonPatternAnalysis, d3f:UserSessionInitConfigAnalysis
- findings typed by the battery (ledger rows: 2): 16 observation(s); CWE the findings carried: CWE-0 ×2, CWE-204 ×1, CWE-497 ×2, CWE-524 ×5, CWE-693 ×4, CWE-943 ×2

## theDAF

- surfaces of record: 71 (fixture: `fixtures/interchange/cross-repo/theDAF.json`)
- heatmap vector (mitred.heatmap.v1, per technique: covered 1.0 / mitigated 0.5 / uncovered 0.0): test-covered 0, mitigated 0, uncovered 71
- aggregate heat (mean over the repo's surfaces, the contract aggregate): 0.0000
- D3FEND defenses mapped (0 defense ids, the report's joint-defense lines): none — every assigned technique is an outstanding gap
- findings typed by the battery (ledger rows: 1): 0 observation(s); CWE the findings carried: none (clean scan — 0 observations recorded with tool, version, date, target, config)

## theSix

- surfaces of record: 7 (fixture: `fixtures/interchange/cross-repo/thesix.json`)
- heatmap vector (mitred.heatmap.v1, per technique: covered 1.0 / mitigated 0.5 / uncovered 0.0): test-covered 0, mitigated 1, uncovered 6
- aggregate heat (mean over the repo's surfaces, the contract aggregate): 0.0714
- D3FEND defenses mapped (17 defense ids, the report's joint-defense lines): d3f:AdministrativeNetworkActivityAnalysis, d3f:ApplicationProtocolCommandAnalysis, d3f:Client-serverPayloadProfiling, d3f:ConnectionAttemptAnalysis, d3f:ExecutableAllowlisting, d3f:ExecutableDenylisting, d3f:Hardware-basedProcessIsolation, d3f:NetworkTrafficCommunityDeviation, d3f:NetworkTrafficFiltering, d3f:NetworkTrafficSignatureAnalysis, d3f:PerHostDownload-UploadRatioAnalysis, d3f:ProcessSpawnAnalysis, d3f:ProtocolMetadataAnomalyDetection, d3f:RemoteTerminalSessionDetection, d3f:SystemCallAnalysis, d3f:SystemCallFiltering, d3f:UserGeolocationLogonPatternAnalysis
- findings typed by the battery (ledger rows: 1): 0 observation(s); CWE the findings carried: none (clean scan — 0 observations recorded with tool, version, date, target, config)

## economic-prv

- surfaces of record: 51 (fixture: `fixtures/interchange/cross-repo/economic-prv.json`)
- heatmap vector (mitred.heatmap.v1, per technique: covered 1.0 / mitigated 0.5 / uncovered 0.0): test-covered 0, mitigated 13, uncovered 38
- aggregate heat (mean over the repo's surfaces, the contract aggregate): 0.1275
- D3FEND defenses mapped (67 defense ids, the report's joint-defense lines): d3f:AccessModeling, d3f:Application-basedProcessIsolation, d3f:ApplicationProtocolCommandAnalysis, d3f:AssetVulnerabilityEnumeration, d3f:AuthenticationCacheInvalidation, d3f:Certificate-basedAuthentication, d3f:CertificateAnalysis, d3f:CertificatePinning, d3f:CertificateRotation, d3f:Client-serverPayloadProfiling, d3f:ConfigurationInventory, d3f:ContentFiltering, d3f:ContentModification, d3f:ContentQuarantine, d3f:CredentialCompromiseScopeAnalysis, d3f:CredentialHardening, d3f:CredentialRevocation, d3f:CredentialRotation, d3f:CredentialTransmissionScoping, d3f:DataInventory, d3f:DecoyFile, d3f:DecoyUserCredential, d3f:DiskEncryption, d3f:DiskErasure, d3f:DiskFormatting, d3f:FileAnalysis, d3f:FileEncryption, d3f:FileEviction, d3f:FileIntegrityMonitoring, d3f:Hardware-basedProcessIsolation, d3f:Hardware-basedWriteProtection, d3f:HardwareComponentInventory, d3f:HostReboot, d3f:HostShutdown, d3f:Kernel-basedProcessIsolation, d3f:LocalFilePermissions, d3f:Multi-factorAuthentication, d3f:NetworkTrafficCommunityDeviation, d3f:NetworkTrafficFiltering, d3f:NetworkTrafficPolicyMapping, d3f:NetworkTrafficSignatureAnalysis, d3f:OutboundTrafficFiltering, d3f:PerHostDownload-UploadRatioAnalysis, d3f:ProcessLineageAnalysis, d3f:ProcessSegmentExecutionPrevention, d3f:ProcessSelf-ModificationDetection, d3f:ProcessSpawnAnalysis, d3f:ProcessSuspension, d3f:ProcessTermination, d3f:ProtocolMetadataAnomalyDetection, d3f:RadiationHardening, d3f:ReissueCredential, d3f:RelayPatternAnalysis, d3f:RemoteFileAccessMediation, d3f:RemoteTerminalSessionDetection, d3f:RestoreConfiguration, d3f:RestoreDatabase, d3f:RestoreFile, d3f:RestoreSoftware, d3f:SegmentAddressOffsetRandomization, d3f:ServiceBinaryVerification, d3f:SoftwareInventory, d3f:SoftwareUpdate, d3f:SystemCallFiltering, d3f:SystemConfigurationPermissions, d3f:UserGeolocationLogonPatternAnalysis, d3f:WebSessionAccessMediation
- findings typed by the battery (ledger rows: 1): 0 observation(s); CWE the findings carried: none (clean scan — 0 observations recorded with tool, version, date, target, config)

## mitred-self

- surfaces of record: 39 (fixture: `fixtures/interchange/mitred-self.json`)
- heatmap vector (mitred.heatmap.v1, per technique: covered 1.0 / mitigated 0.5 / uncovered 0.0): test-covered 0, mitigated 10, uncovered 29
- aggregate heat (mean over the repo's surfaces, the contract aggregate): 0.1282
- D3FEND defenses mapped (46 defense ids, the report's joint-defense lines): d3f:Application-basedProcessIsolation, d3f:ApplicationProtocolCommandAnalysis, d3f:Client-serverPayloadProfiling, d3f:ContentFiltering, d3f:ContentModification, d3f:ContentQuarantine, d3f:DataInventory, d3f:DecoyFile, d3f:DomainTrustPolicy, d3f:DynamicAnalysis, d3f:EmulatedFileAnalysis, d3f:ExecutableAllowlisting, d3f:ExecutableDenylisting, d3f:FileAnalysis, d3f:FileEncryption, d3f:FileEviction, d3f:FileIntegrityMonitoring, d3f:Hardware-basedProcessIsolation, d3f:HostReboot, d3f:HostShutdown, d3f:Kernel-basedProcessIsolation, d3f:LocalFilePermissions, d3f:NetworkTrafficCommunityDeviation, d3f:NetworkTrafficFiltering, d3f:NetworkTrafficSignatureAnalysis, d3f:PerHostDownload-UploadRatioAnalysis, d3f:ProcessLineageAnalysis, d3f:ProcessSegmentExecutionPrevention, d3f:ProcessSelf-ModificationDetection, d3f:ProcessSpawnAnalysis, d3f:ProcessSuspension, d3f:ProcessTermination, d3f:ProtocolMetadataAnomalyDetection, d3f:RemoteFileAccessMediation, d3f:RemoteTerminalSessionDetection, d3f:RestoreDatabase, d3f:RestoreFile, d3f:ScheduledJobAnalysis, d3f:SegmentAddressOffsetRandomization, d3f:SystemCallAnalysis, d3f:SystemCallFiltering, d3f:SystemConfigurationPermissions, d3f:SystemDaemonMonitoring, d3f:SystemFileAnalysis, d3f:UserGeolocationLogonPatternAnalysis, d3f:WebSessionAccessMediation
- findings typed by the battery (ledger rows: 1): 3 observation(s); CWE the findings carried: CWE-524 ×1, none ×2

## Corpus-wide (the union)

- surfaces (the union interchange row count): 270
- distinct techniques assigned by the mapping: 270 (867-technique corpus; 597 left recorded unmapped, never dropped)
- distinct techniques test-covered: 0 — none
- distinct techniques defense-mitigated (0.5): 84
- distinct techniques uncovered (0.0): 186
- findings (the union consumer row count): 19; CWE the battery typed: CWE-0 ×2, CWE-204 ×1, CWE-497 ×2, CWE-524 ×6, CWE-693 ×4, CWE-943 ×2, none ×2
- CAPEC patterns: 0 mapped corpus-wide (the full-bundle catalog snapshot carries the MITRE mitigations + D3FEND published-counter datasets; the CAPEC pattern dataset is not in the landed ingest options — `mitred ingest --attack` loads ATT&CK + counters only, and the report prints `0 patterns / 0 weaknesses` — recorded, not feigned)

## The uncovered list (computed — the report's punchline)

| repo | uncovered techniques (contract 0.0) |
|---|---|
| directus-rs | T1028, T1035, T1192, T1193, T1194, T1562.011, T1562.012, T1564.001, T1564.004, T1564.010, T1564.011, T1564.012 … +30 more |
| theDAF | T1584.008, T1585, T1585.001, T1585.002, T1585.003, T1586, T1586.001, T1586.002, T1586.003, T1587, T1587.001, T1587.002 … +59 more |
| theSix | T1601, T1601.001, T1601.002, T1602, T1602.001, T1602.002 |
| economic-prv | T1608, T1608.001, T1608.002, T1608.003, T1608.004, T1608.005, T1608.006, T1608.007, T1609, T1610, T1611, T1612 … +26 more |
| mitred-self | T1046, T1683.001, T1683.002, T1684, T1684.001, T1684.002, T1685, T1685.001, T1685.002, T1685.003, T1685.004, T1685.005 … +17 more |

## Per-repo heatmap vectors (the five-repo heatmap)

| repo | surfaces | mean heat (contract aggregate) | 1.0 rows | 0.5 rows | 0.0 rows |
|---|---|---|---|---|---|
| directus-rs | 102 | 0.2941 | 0 | 60 | 42 |
| theDAF | 71 | 0.0000 | 0 | 0 | 71 |
| theSix | 7 | 0.0714 | 0 | 1 | 6 |
| economic-prv | 51 | 0.1275 | 0 | 13 | 38 |
| mitred-self | 39 | 0.1282 | 0 | 10 | 29 |

- contract check: every per-surface heat sits in the contract range {0.0, 0.5, 1.0} and every aggregate above is the mean of its surface rows (the mean rule is the contract's) — values in this table are read from the report's own per-surface heat lines, so the table cannot disagree with the report.

## Cross-checks (machine-asserted on the way in)

- ledger observation counts (mitred-serve: 3, directus-rs-fork: 14, directus-rs-engine: 2, theDAF: 0, theSix: 0, economic-prv: 0) == union consumer findings (19) — equality checked, not stated
- the report's honesty line, verbatim: `31.1% computed (84/270 surface techniques countered by >= 1 defense) — a computed figure, not a claim`
- this table's mitigated/technique rows: 84, surfaces: 270 — the N/N in the report's line matches (84/270)
- every per-surface heat line (270) is inside the contract range {0.0, 0.5, 1.0}
- the six per-target ledgers of record carry the battery's observation counts; the union consumer merges them with no ids renamed and no rows dropped — 19 == 19

