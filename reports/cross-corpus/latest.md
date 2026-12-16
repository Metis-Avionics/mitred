# mitred — cross-corpus readout (the directus example over the five-repo threat-mapping union)

- sources pinned: local main @ ca4c270 (the surface-emitter wave 5ac563b + the scan-orchestrator ledgers + the mitred-self extension bfa1107) — MAP-RENDERER wave 2026-12-16
- artifact fingerprints (sha256/16): union-interchange 24018fc2fbc07a25 · union-consumer 4e92a7677a309c48 · attack-surface c76bc52f105a6c63 · econ 349014066da9ea03 · coverage-tables 1a4286a8d58b9bc1 — the union + consumer regenerate deterministically via tools/cross_corpus_union.py (two-run byte proof)

---

# MITRE attack-surface report — matchgorithm validated use case

- interchange: mitred.interchange.v1 (270 nodes, 221 edges) — MAP-RENDERER union builder (tools/cross_corpus_union.py, 2026-12-16) — the five committed cross-repo fixtures merged with their documented ext: merge keys (fixtures/interchange/cross-repo/README.md): directus-rs.json + theDAF.json + thesix.json + economic-prv.json + ../mitred-self.json = 270 nodes, 221 edges; ext: anchors remapped to their owning nodes (ext:thesix -> crate:thesix, ext:daf-core -> crate:daf-core) and the placeholder ext: nodes dropped; every node's basis/source rides its originating fixture verbatim — no rows invented, no edges added beyond the committed five
- findings: mitred.findings.v1 (19 findings, 0 tested-by edges) — MAP-RENDERER union of the six per-target ingest-findings emissions (tools/cross_corpus_union.py, 2026-12-16; the per-target in-runs ran with --interchange reports/cross-corpus/union-interchange.json — mitred-serve: 3 finding(s), 0 tested-by row(s); directus-rs-fork: 14 finding(s), 0 tested-by row(s); directus-rs-engine: 2 finding(s), 0 tested-by row(s); theDAF: 0 finding(s), 0 tested-by row(s); theSix: 0 finding(s), 0 tested-by row(s); economic-prv: 0 finding(s), 0 tested-by row(s) — findings concatenated in fixed target order (mitred-serve, directus-rs-fork, directus-rs-engine, theDAF, theSix, economic-prv), no ids renamed, no rows dropped
- catalog: 867 techniques / 15 tactics / 44 mitigations / 0 patterns / 0 weaknesses / 149 defenses
- mapping: assignment cost 476.0000, 597 technique(s) unmapped — matchgorithm mapping (seed 42, stamp 13679457532755275413)

## agent:eph-evidence (heat 0.00, gap rank 1)
- technique: T1622 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1622: no defense mapped — outstanding

## agent:eph-helix (heat 0.50, gap rank 2)
- technique: T1614.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ConfigurationInventory
- defense: d3f:DataInventory
- defense: d3f:RestoreConfiguration
- defense: d3f:RestoreDatabase
- defense: d3f:SystemConfigurationPermissions
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1614.001: mitigated, no TESTED_BY evidence

## agent:eph-publish (heat 0.50, gap rank 3)
- technique: T1620 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ProcessSegmentExecutionPrevention
- defense: d3f:SegmentAddressOffsetRandomization
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1620: mitigated, no TESTED_BY evidence

## agent:mitred-cli (heat 0.50, gap rank 4)
- technique: T1053 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:Application-basedProcessIsolation
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:ExecutableAllowlisting
- defense: d3f:ExecutableDenylisting
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:Hardware-basedProcessIsolation
- defense: d3f:HostReboot
- defense: d3f:HostShutdown
- defense: d3f:Kernel-basedProcessIsolation
- defense: d3f:LocalFilePermissions
- defense: d3f:ProcessLineageAnalysis
- defense: d3f:ProcessSelf-ModificationDetection
- defense: d3f:ProcessSpawnAnalysis
- defense: d3f:ProcessSuspension
- defense: d3f:ProcessTermination
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreFile
- defense: d3f:ScheduledJobAnalysis
- defense: d3f:SystemCallAnalysis
- defense: d3f:SystemCallFiltering
- defense: d3f:SystemDaemonMonitoring
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1053: mitigated, no TESTED_BY evidence

## agent:thesix-xtask (heat 0.50, gap rank 5)
- technique: T1047 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:AdministrativeNetworkActivityAnalysis
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:ConnectionAttemptAnalysis
- defense: d3f:ExecutableAllowlisting
- defense: d3f:ExecutableDenylisting
- defense: d3f:Hardware-basedProcessIsolation
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProcessSpawnAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:SystemCallAnalysis
- defense: d3f:SystemCallFiltering
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1047: mitigated, no TESTED_BY evidence

## crate:daf-agents (heat 0.00, gap rank 6)
- technique: T1586.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1586.002: no defense mapped — outstanding

## crate:daf-algorithms (heat 0.00, gap rank 7)
- technique: T1586.003 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1586.003: no defense mapped — outstanding

## crate:daf-application (heat 0.00, gap rank 8)
- technique: T1586 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1586: no defense mapped — outstanding

## crate:daf-core (heat 0.00, gap rank 9)
- technique: T1584.008 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1584.008: no defense mapped — outstanding

## crate:daf-crypto (heat 0.00, gap rank 10)
- technique: T1585 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1585: no defense mapped — outstanding

## crate:daf-ffi (heat 0.00, gap rank 11)
- technique: T1586.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1586.001: no defense mapped — outstanding

## crate:daf-http (heat 0.00, gap rank 12)
- technique: T1585.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1585.001: no defense mapped — outstanding

## crate:daf-messaging (heat 0.00, gap rank 13)
- technique: T1585.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1585.002: no defense mapped — outstanding

## crate:daf-repository (heat 0.00, gap rank 14)
- technique: T1587.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1587.001: no defense mapped — outstanding

## crate:daf-resilience (heat 0.00, gap rank 15)
- technique: T1587 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1587: no defense mapped — outstanding

## crate:daf-runtime (heat 0.00, gap rank 16)
- technique: T1585.003 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1585.003: no defense mapped — outstanding

## crate:daf-six (heat 0.00, gap rank 17)
- technique: T1587.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1587.002: no defense mapped — outstanding

## crate:directus-agents (heat 0.50, gap rank 18)
- technique: T1564 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationConfigurationHardening
- defense: d3f:AssetVulnerabilityEnumeration
- defense: d3f:ConfigurationInventory
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DataInventory
- defense: d3f:DecoyFile
- defense: d3f:DisableRemoteAccess
- defense: d3f:DiskEncryption
- defense: d3f:DynamicAnalysis
- defense: d3f:EmulatedFileAnalysis
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileFormatVerification
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreConfiguration
- defense: d3f:RestoreDatabase
- defense: d3f:RestoreFile
- defense: d3f:RestoreSoftware
- defense: d3f:ServiceBinaryVerification
- defense: d3f:SoftwareInventory
- defense: d3f:SoftwareUpdate
- defense: d3f:SystemConfigurationPermissions
- defense: d3f:UserSessionInitConfigAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1564: mitigated, no TESTED_BY evidence

## crate:directus-api (heat 0.50, gap rank 19)
- technique: T1189 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:HomoglyphDetection
- defense: d3f:IdentifierActivityAnalysis
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProcessSegmentExecutionPrevention
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:SegmentAddressOffsetRandomization
- defense: d3f:URLAnalysis
- defense: d3f:URLReputationAnalysis
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1189: mitigated, no TESTED_BY evidence

## crate:directus-auth (heat 0.00, gap rank 20)
- technique: T1562.012 — heatmap 0.00
- capec: none mapped
- cwe: CWE-287
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1562.012: no defense mapped — outstanding

## crate:directus-cache (heat 0.50, gap rank 21)
- technique: T1563.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:SessionTermination
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1563.001: mitigated, no TESTED_BY evidence

## crate:directus-core (heat 0.50, gap rank 22)
- technique: T1562.009 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ConfigurationInventory
- defense: d3f:ContentQuarantine
- defense: d3f:RestoreConfiguration
- defense: d3f:SystemInitConfigAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1562.009: mitigated, no TESTED_BY evidence

## crate:directus-db (heat 0.00, gap rank 23)
- technique: T1562.011 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1562.011: no defense mapped — outstanding

## crate:directus-ext-host (heat 0.00, gap rank 24)
- technique: T1028 — heatmap 0.00
- capec: none mapped
- cwe: CWE-918
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1028: no defense mapped — outstanding

## crate:directus-flows (heat 0.50, gap rank 25)
- technique: T1564.002 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreFile
- defense: d3f:UserSessionInitConfigAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1564.002: mitigated, no TESTED_BY evidence

## crate:directus-mcp (heat 0.50, gap rank 26)
- technique: T1190 — heatmap 0.50
- capec: none mapped
- cwe: CWE-770
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:DatabaseQueryStringAnalysis
- defense: d3f:InboundSessionVolumeAnalysis
- defense: d3f:InboundTrafficFiltering
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProcessSegmentExecutionPrevention
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:SegmentAddressOffsetRandomization
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1190: mitigated, no TESTED_BY evidence

## crate:directus-permissions (heat 0.50, gap rank 27)
- technique: T1562.013 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:EndpointHealthBeacon
- defense: d3f:LogicalLinkMapping
- defense: d3f:NetworkNodeInventory
- defense: d3f:PhysicalLinkMapping
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1562.013: mitigated, no TESTED_BY evidence

## crate:directus-query (heat 0.50, gap rank 28)
- technique: T1563 — heatmap 0.50
- capec: none mapped
- cwe: CWE-20
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:SessionTermination
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1563: mitigated, no TESTED_BY evidence

## crate:directus-router (heat 0.00, gap rank 29)
- technique: T1564.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1564.001: no defense mapped — outstanding

## crate:directus-schema (heat 0.50, gap rank 30)
- technique: T1562.010 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:SystemVulnerabilityAssessment
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1562.010: mitigated, no TESTED_BY evidence

## crate:directus-store (heat 0.50, gap rank 31)
- technique: T1563.002 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:SessionTermination
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1563.002: mitigated, no TESTED_BY evidence

## crate:directus-web (heat 0.50, gap rank 32)
- technique: T1564.003 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DataInventory
- defense: d3f:DecoyFile
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreDatabase
- defense: d3f:RestoreFile
- defense: d3f:SystemConfigurationPermissions
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1564.003: mitigated, no TESTED_BY evidence

## crate:directus-xtask (heat 0.50, gap rank 33)
- technique: T1564.005 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:DataInventory
- defense: d3f:DiskEncryption
- defense: d3f:RestoreDatabase
- defense: d3f:SystemConfigurationPermissions
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1564.005: mitigated, no TESTED_BY evidence

## crate:directus-xtest (heat 0.00, gap rank 34)
- technique: T1564.004 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1564.004: no defense mapped — outstanding

## crate:ep-xtask (heat 0.00, gap rank 35)
- technique: T1613 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1613: no defense mapped — outstanding

## crate:mitred-config (heat 0.50, gap rank 36)
- technique: T1007 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ExecutableAllowlisting
- defense: d3f:ExecutableDenylisting
- defense: d3f:Hardware-basedProcessIsolation
- defense: d3f:ProcessSpawnAnalysis
- defense: d3f:SystemCallAnalysis
- defense: d3f:SystemCallFiltering
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1007: mitigated, no TESTED_BY evidence

## crate:mitred-core (heat 0.00, gap rank 37)
- technique: T1683.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1683.001: no defense mapped — outstanding

## crate:mitred-economics (heat 0.00, gap rank 38)
- technique: T1684 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1684: no defense mapped — outstanding

## crate:mitred-gates (heat 0.00, gap rank 39)
- technique: T1683.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1683.002: no defense mapped — outstanding

## crate:mitred-graph (heat 0.50, gap rank 40)
- technique: T1016 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:DynamicAnalysis
- defense: d3f:EmulatedFileAnalysis
- defense: d3f:ExecutableAllowlisting
- defense: d3f:ExecutableDenylisting
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:Hardware-basedProcessIsolation
- defense: d3f:LocalFilePermissions
- defense: d3f:ProcessSpawnAnalysis
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreFile
- defense: d3f:SystemCallAnalysis
- defense: d3f:SystemCallFiltering
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1016: mitigated, no TESTED_BY evidence

## crate:mitred-ingest (heat 0.50, gap rank 41)
- technique: T1012 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:DataInventory
- defense: d3f:RestoreDatabase
- defense: d3f:SystemCallAnalysis
- defense: d3f:SystemCallFiltering
- defense: d3f:SystemConfigurationPermissions
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1012: mitigated, no TESTED_BY evidence

## crate:mitred-matchgorithm (heat 0.50, gap rank 42)
- technique: T1016.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:DynamicAnalysis
- defense: d3f:EmulatedFileAnalysis
- defense: d3f:ExecutableAllowlisting
- defense: d3f:ExecutableDenylisting
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:Hardware-basedProcessIsolation
- defense: d3f:LocalFilePermissions
- defense: d3f:ProcessSpawnAnalysis
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreFile
- defense: d3f:SystemCallAnalysis
- defense: d3f:SystemCallFiltering
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1016.001: mitigated, no TESTED_BY evidence

## crate:mitred-report (heat 0.00, gap rank 43)
- technique: T1684.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1684.001: no defense mapped — outstanding

## crate:mitred-scanners (heat 0.50, gap rank 44)
- technique: T1010 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ExecutableAllowlisting
- defense: d3f:ExecutableDenylisting
- defense: d3f:Hardware-basedProcessIsolation
- defense: d3f:ProcessSpawnAnalysis
- defense: d3f:SystemCallAnalysis
- defense: d3f:SystemCallFiltering
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1010: mitigated, no TESTED_BY evidence

## crate:mitred-serve (heat 0.00, gap rank 45)
- technique: T1685 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1685: no defense mapped — outstanding

## crate:prv-assurance (heat 0.00, gap rank 46)
- technique: T1612 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1612: no defense mapped — outstanding

## crate:prv-cache (heat 0.00, gap rank 47)
- technique: T1608.007 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1608.007: no defense mapped — outstanding

## crate:prv-cli (heat 0.00, gap rank 48)
- technique: T1608.004 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1608.004: no defense mapped — outstanding

## crate:prv-core (heat 0.50, gap rank 49)
- technique: T1606 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:AuthenticationCacheInvalidation
- defense: d3f:CredentialCompromiseScopeAnalysis
- defense: d3f:CredentialHardening
- defense: d3f:CredentialRevocation
- defense: d3f:CredentialRotation
- defense: d3f:CredentialTransmissionScoping
- defense: d3f:DecoyUserCredential
- defense: d3f:Multi-factorAuthentication
- defense: d3f:ReissueCredential
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1606: mitigated, no TESTED_BY evidence

## crate:prv-data (heat 0.00, gap rank 50)
- technique: T1608.002 — heatmap 0.00
- capec: none mapped
- cwe: CWE-22
- cwe: CWE-20
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1608.002: no defense mapped — outstanding

## crate:prv-evaluation (heat 0.00, gap rank 51)
- technique: T1608.003 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1608.003: no defense mapped — outstanding

## crate:prv-filter (heat 0.50, gap rank 52)
- technique: T1606.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:AuthenticationCacheInvalidation
- defense: d3f:CredentialCompromiseScopeAnalysis
- defense: d3f:CredentialHardening
- defense: d3f:CredentialRevocation
- defense: d3f:CredentialRotation
- defense: d3f:CredentialTransmissionScoping
- defense: d3f:DecoyUserCredential
- defense: d3f:Multi-factorAuthentication
- defense: d3f:ReissueCredential
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1606.001: mitigated, no TESTED_BY evidence

## crate:prv-geometry (heat 0.00, gap rank 53)
- technique: T1608.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1608.001: no defense mapped — outstanding

## crate:prv-monte-carlo (heat 0.50, gap rank 54)
- technique: T1606.002 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:AuthenticationCacheInvalidation
- defense: d3f:CredentialCompromiseScopeAnalysis
- defense: d3f:CredentialHardening
- defense: d3f:CredentialRevocation
- defense: d3f:CredentialRotation
- defense: d3f:CredentialTransmissionScoping
- defense: d3f:DecoyUserCredential
- defense: d3f:Multi-factorAuthentication
- defense: d3f:ReissueCredential
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1606.002: mitigated, no TESTED_BY evidence

## crate:prv-optimizer (heat 0.00, gap rank 55)
- technique: T1609 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1609: no defense mapped — outstanding

## crate:prv-osint-db (heat 0.00, gap rank 56)
- technique: T1610 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1610: no defense mapped — outstanding

## crate:prv-pipeline (heat 0.00, gap rank 57)
- technique: T1611 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1611: no defense mapped — outstanding

## crate:prv-policy (heat 0.00, gap rank 58)
- technique: T1608 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1608: no defense mapped — outstanding

## crate:thesix (heat 0.00, gap rank 59)
- technique: T1601 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1601: no defense mapped — outstanding

## deploy:dr-deploy (heat 0.50, gap rank 60)
- technique: T1574 — heatmap 0.50
- capec: none mapped
- cwe: CWE-798
- defense: d3f:AssetVulnerabilityEnumeration
- defense: d3f:ConfigurationInventory
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:DynamicAnalysis
- defense: d3f:EmulatedFileAnalysis
- defense: d3f:ExecutableAllowlisting
- defense: d3f:ExecutableDenylisting
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreConfiguration
- defense: d3f:RestoreFile
- defense: d3f:RestoreSoftware
- defense: d3f:ServiceBinaryVerification
- defense: d3f:SoftwareInventory
- defense: d3f:SoftwareUpdate
- defense: d3f:SystemFileAnalysis
- defense: d3f:SystemInitConfigAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1574: mitigated, no TESTED_BY evidence

## fld:daf-agents.rig (heat 0.00, gap rank 61)
- technique: T1592.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1592.002: no defense mapped — outstanding

## fld:daf-algorithms.compute (heat 0.00, gap rank 62)
- technique: T1592.003 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1592.003: no defense mapped — outstanding

## fld:daf-application.dataaccess (heat 0.00, gap rank 63)
- technique: T1592 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1592: no defense mapped — outstanding

## fld:daf-core.generation (heat 0.00, gap rank 64)
- technique: T1591.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1591.002: no defense mapped — outstanding

## fld:daf-core.shapes (heat 0.00, gap rank 65)
- technique: T1591.003 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1591.003: no defense mapped — outstanding

## fld:daf-repository.memory (heat 0.00, gap rank 66)
- technique: T1592.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1592.001: no defense mapped — outstanding

## fld:daf-resilience.bucket (heat 0.00, gap rank 67)
- technique: T1592.004 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1592.004: no defense mapped — outstanding

## fld:daf-route.data-post (heat 0.00, gap rank 68)
- technique: T1588 — heatmap 0.00
- capec: none mapped
- cwe: CWE-502
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1588: no defense mapped — outstanding

## fld:daf-route.data-put-delete (heat 0.00, gap rank 69)
- technique: T1588.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1588.001: no defense mapped — outstanding

## fld:daf-route.query (heat 0.00, gap rank 70)
- technique: T1587.004 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1587.004: no defense mapped — outstanding

## fld:daf-runtime.handle (heat 0.00, gap rank 71)
- technique: T1591.004 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1591.004: no defense mapped — outstanding

## fld:daf-six.facade (heat 0.00, gap rank 72)
- technique: T1593 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1593: no defense mapped — outstanding

## fld:daf-tls.client (heat 0.00, gap rank 73)
- technique: T1588.004 — heatmap 0.00
- capec: none mapped
- cwe: CWE-295
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1588.004: no defense mapped — outstanding

## fld:daf-tls.server (heat 0.00, gap rank 74)
- technique: T1588.003 — heatmap 0.00
- capec: none mapped
- cwe: CWE-295
- cwe: CWE-326
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1588.003: no defense mapped — outstanding

## fld:daff-data (heat 0.00, gap rank 75)
- technique: T1588.005 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1588.005: no defense mapped — outstanding

## fld:daff-pqc (heat 0.00, gap rank 76)
- technique: T1589.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1589.001: no defense mapped — outstanding

## fld:daff.binding.errbytes (heat 0.00, gap rank 77)
- technique: T1589 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1589: no defense mapped — outstanding

## fld:daff.binding.new-free (heat 0.00, gap rank 78)
- technique: T1588.006 — heatmap 0.00
- capec: none mapped
- cwe: CWE-415
- cwe: CWE-476
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1588.006: no defense mapped — outstanding

## fld:daff.binding.ops (heat 0.00, gap rank 79)
- technique: T1588.007 — heatmap 0.00
- capec: none mapped
- cwe: CWE-125
- cwe: CWE-476
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1588.007: no defense mapped — outstanding

## fld:daff.pqc.dsa (heat 0.00, gap rank 80)
- technique: T1589.003 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1589.003: no defense mapped — outstanding

## fld:daff.pqc.kem (heat 0.00, gap rank 81)
- technique: T1590 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1590: no defense mapped — outstanding

## fld:daff.pqc.keyring (heat 0.00, gap rank 82)
- technique: T1589.002 — heatmap 0.00
- capec: none mapped
- cwe: CWE-798
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1589.002: no defense mapped — outstanding

## fld:dafh-routes (heat 0.00, gap rank 83)
- technique: T1587.003 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1587.003: no defense mapped — outstanding

## fld:dafh-tls (heat 0.00, gap rank 84)
- technique: T1588.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1588.002: no defense mapped — outstanding

## fld:dafm-registry (heat 0.00, gap rank 85)
- technique: T1591 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1591: no defense mapped — outstanding

## fld:dafm-topics (heat 0.00, gap rank 86)
- technique: T1590.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1590.001: no defense mapped — outstanding

## fld:dafm.envelopes (heat 0.00, gap rank 87)
- technique: T1591.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1591.001: no defense mapped — outstanding

## fld:dafm.topic.deadletter (heat 0.00, gap rank 88)
- technique: T1590.006 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1590.006: no defense mapped — outstanding

## fld:dafm.topic.export (heat 0.00, gap rank 89)
- technique: T1590.005 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1590.005: no defense mapped — outstanding

## fld:dafm.topic.flow (heat 0.00, gap rank 90)
- technique: T1590.003 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1590.003: no defense mapped — outstanding

## fld:dafm.topic.mail (heat 0.00, gap rank 91)
- technique: T1590.004 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1590.004: no defense mapped — outstanding

## fld:dafm.topic.schedule (heat 0.00, gap rank 92)
- technique: T1590.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1590.002: no defense mapped — outstanding

## fld:dr-auth.verify-token (heat 0.00, gap rank 93)
- technique: T1569.002 — heatmap 0.00
- capec: none mapped
- cwe: CWE-287
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1569.002: no defense mapped — outstanding

## fld:dr-core.error-taxonomy (heat 0.50, gap rank 94)
- technique: T1573 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:CertificateAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:OutboundTrafficFiltering
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RelayPatternAnalysis
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:RestoreFile
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1573: mitigated, no TESTED_BY evidence

## fld:dr-ext.caps (heat 0.50, gap rank 95)
- technique: T1568.002 — heatmap 0.50
- capec: none mapped
- cwe: CWE-918
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:DNSAllowlisting
- defense: d3f:DNSDenylisting
- defense: d3f:DNSTrafficAnalysis
- defense: d3f:ForwardResolutionDomainDenylisting
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:OutboundTrafficFiltering
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RelayPatternAnalysis
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:ReverseResolutionIPDenylisting
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1568.002: mitigated, no TESTED_BY evidence

## fld:dr-ext.log-sleep (heat 0.50, gap rank 96)
- technique: T1568.003 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:DNSAllowlisting
- defense: d3f:DNSDenylisting
- defense: d3f:DNSTrafficAnalysis
- defense: d3f:ForwardResolutionDomainDenylisting
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:OutboundTrafficFiltering
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RelayPatternAnalysis
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:ReverseResolutionIPDenylisting
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1568.003: mitigated, no TESTED_BY evidence

## fld:dr-ext.scope (heat 0.00, gap rank 97)
- technique: T1569 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1569: no defense mapped — outstanding

## fld:dr-mcp.catalog-content (heat 0.00, gap rank 98)
- technique: T1669 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1669: no defense mapped — outstanding

## fld:dr-mcp.catalog-schema (heat 0.50, gap rank 99)
- technique: T1568 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:DNSAllowlisting
- defense: d3f:DNSDenylisting
- defense: d3f:DNSTrafficAnalysis
- defense: d3f:ForwardResolutionDomainDenylisting
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:OutboundTrafficFiltering
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RelayPatternAnalysis
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:ReverseResolutionIPDenylisting
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1568: mitigated, no TESTED_BY evidence

## fld:dr-mcp.lane (heat 0.00, gap rank 100)
- technique: T1659 — heatmap 0.00
- capec: none mapped
- cwe: CWE-770
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1659: no defense mapped — outstanding

## fld:dr-mcp.registry-roots (heat 0.50, gap rank 101)
- technique: T1568.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:DNSAllowlisting
- defense: d3f:DNSDenylisting
- defense: d3f:DNSTrafficAnalysis
- defense: d3f:ForwardResolutionDomainDenylisting
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:OutboundTrafficFiltering
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RelayPatternAnalysis
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:ReverseResolutionIPDenylisting
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1568.001: mitigated, no TESTED_BY evidence

## fld:dr-mw (heat 0.50, gap rank 102)
- technique: T1565 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:DynamicAnalysis
- defense: d3f:EmulatedFileAnalysis
- defense: d3f:ExecutableAllowlisting
- defense: d3f:ExecutableDenylisting
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:RestoreFile
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1565: mitigated, no TESTED_BY evidence

## fld:dr-mw.token-extract (heat 0.00, gap rank 103)
- technique: T1566.004 — heatmap 0.00
- capec: none mapped
- cwe: CWE-20
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1566.004: no defense mapped — outstanding

## fld:dr-mw.token-verify (heat 0.50, gap rank 104)
- technique: T1565.002 — heatmap 0.50
- capec: none mapped
- cwe: CWE-798
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1565.002: mitigated, no TESTED_BY evidence

## fld:dr-mw.valve-503 (heat 0.50, gap rank 105)
- technique: T1565.003 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:DynamicAnalysis
- defense: d3f:EmulatedFileAnalysis
- defense: d3f:ExecutableAllowlisting
- defense: d3f:ExecutableDenylisting
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreFile
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1565.003: mitigated, no TESTED_BY evidence

## fld:dr-op.basic (heat 0.50, gap rank 106)
- technique: T1567 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:OutboundTrafficFiltering
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RelayPatternAnalysis
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1567: mitigated, no TESTED_BY evidence

## fld:dr-op.condition (heat 0.00, gap rank 107)
- technique: T1564.014 — heatmap 0.00
- capec: none mapped
- cwe: CWE-20
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1564.014: no defense mapped — outstanding

## fld:dr-op.exec (heat 0.00, gap rank 108)
- technique: T1035 — heatmap 0.00
- capec: none mapped
- cwe: CWE-94
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1035: no defense mapped — outstanding

## fld:dr-op.lanes (heat 0.50, gap rank 109)
- technique: T1565.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreFile
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1565.001: mitigated, no TESTED_BY evidence

## fld:dr-op.request (heat 0.00, gap rank 110)
- technique: T1564.013 — heatmap 0.00
- capec: none mapped
- cwe: CWE-918
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1564.013: no defense mapped — outstanding

## fld:dr-op.unknown-refusal (heat 0.50, gap rank 111)
- technique: T1567.002 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:OutboundTrafficFiltering
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RelayPatternAnalysis
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1567.002: mitigated, no TESTED_BY evidence

## fld:dr-op.valves (heat 0.50, gap rank 112)
- technique: T1567.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:OutboundTrafficFiltering
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RelayPatternAnalysis
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1567.001: mitigated, no TESTED_BY evidence

## fld:dr-ops (heat 0.00, gap rank 113)
- technique: T1564.011 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1564.011: no defense mapped — outstanding

## fld:dr-ops.ported (heat 0.00, gap rank 114)
- technique: T1564.012 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1564.012: no defense mapped — outstanding

## fld:dr-permissions.accountability (heat 0.00, gap rank 115)
- technique: T1569.003 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1569.003: no defense mapped — outstanding

## fld:dr-query.qs-parser (heat 0.50, gap rank 116)
- technique: T1570 — heatmap 0.50
- capec: none mapped
- cwe: CWE-20
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:ConnectionAttemptAnalysis
- defense: d3f:FileCarving
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1570: mitigated, no TESTED_BY evidence

## fld:dr-router.rungs (heat 0.50, gap rank 117)
- technique: T1573.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:OutboundTrafficFiltering
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RelayPatternAnalysis
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1573.001: mitigated, no TESTED_BY evidence

## fld:dr-routes (heat 0.00, gap rank 118)
- technique: T1192 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1192: no defense mapped — outstanding

## fld:dr-rtd.auth (heat 0.50, gap rank 119)
- technique: T1195.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:AssetVulnerabilityEnumeration
- defense: d3f:RestoreSoftware
- defense: d3f:SoftwareInventory
- defense: d3f:SoftwareUpdate
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1195.001: mitigated, no TESTED_BY evidence

## fld:dr-rtd.items (heat 0.00, gap rank 120)
- technique: T1193 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1193: no defense mapped — outstanding

## fld:dr-rtd.schema-apply (heat 0.50, gap rank 121)
- technique: T1200 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:HardwareComponentInventory
- defense: d3f:RadiationHardening
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1200: mitigated, no TESTED_BY evidence

## fld:dr-rtd.server (heat 0.50, gap rank 122)
- technique: T1564.006 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:AssetVulnerabilityEnumeration
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreFile
- defense: d3f:RestoreSoftware
- defense: d3f:ServiceBinaryVerification
- defense: d3f:SoftwareInventory
- defense: d3f:SoftwareUpdate
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1564.006: mitigated, no TESTED_BY evidence

## fld:dr-rte.auth-login (heat 0.50, gap rank 123)
- technique: T1195.002 — heatmap 0.50
- capec: none mapped
- cwe: CWE-307
- defense: d3f:AssetVulnerabilityEnumeration
- defense: d3f:RestoreSoftware
- defense: d3f:SoftwareInventory
- defense: d3f:SoftwareUpdate
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1195.002: mitigated, no TESTED_BY evidence

## fld:dr-rte.auth-logout (heat 0.50, gap rank 124)
- technique: T1199 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:ConnectionAttemptAnalysis
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:SessionTermination
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1199: mitigated, no TESTED_BY evidence

## fld:dr-rte.auth-refresh (heat 0.50, gap rank 125)
- technique: T1195.003 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:HardwareComponentInventory
- defense: d3f:RadiationHardening
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1195.003: mitigated, no TESTED_BY evidence

## fld:dr-rte.ddl-collections (heat 0.50, gap rank 126)
- technique: T1566 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DataInventory
- defense: d3f:DecoyFile
- defense: d3f:DynamicAnalysis
- defense: d3f:EmailFiltering
- defense: d3f:EmailRemoval
- defense: d3f:EmulatedFileAnalysis
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:HomoglyphDetection
- defense: d3f:IdentifierActivityAnalysis
- defense: d3f:InboundSessionVolumeAnalysis
- defense: d3f:InboundTrafficFiltering
- defense: d3f:LocalFilePermissions
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:RestoreEmail
- defense: d3f:RestoreFile
- defense: d3f:SenderMTAReputationAnalysis
- defense: d3f:SenderReputationAnalysis
- defense: d3f:URLAnalysis
- defense: d3f:URLReputationAnalysis
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1566: mitigated, no TESTED_BY evidence

## fld:dr-rte.ddl-permissions (heat 0.50, gap rank 127)
- technique: T1566.002 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DataInventory
- defense: d3f:DecoyFile
- defense: d3f:DynamicAnalysis
- defense: d3f:EmailFiltering
- defense: d3f:EmailRemoval
- defense: d3f:EmulatedFileAnalysis
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:HomoglyphDetection
- defense: d3f:IdentifierActivityAnalysis
- defense: d3f:InboundSessionVolumeAnalysis
- defense: d3f:InboundTrafficFiltering
- defense: d3f:LocalFilePermissions
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:RestoreEmail
- defense: d3f:RestoreFile
- defense: d3f:SenderMTAReputationAnalysis
- defense: d3f:SenderReputationAnalysis
- defense: d3f:URLAnalysis
- defense: d3f:URLReputationAnalysis
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1566.002: mitigated, no TESTED_BY evidence

## fld:dr-rte.ddl-policies (heat 0.50, gap rank 128)
- technique: T1566.003 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:HomoglyphDetection
- defense: d3f:IdentifierActivityAnalysis
- defense: d3f:LocalFilePermissions
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreFile
- defense: d3f:URLAnalysis
- defense: d3f:URLReputationAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1566.003: mitigated, no TESTED_BY evidence

## fld:dr-rte.ddl-relations (heat 0.50, gap rank 129)
- technique: T1566.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DataInventory
- defense: d3f:DecoyFile
- defense: d3f:DynamicAnalysis
- defense: d3f:EmailFiltering
- defense: d3f:EmailRemoval
- defense: d3f:EmulatedFileAnalysis
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:HomoglyphDetection
- defense: d3f:InboundSessionVolumeAnalysis
- defense: d3f:InboundTrafficFiltering
- defense: d3f:LocalFilePermissions
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:RestoreEmail
- defense: d3f:RestoreFile
- defense: d3f:SenderMTAReputationAnalysis
- defense: d3f:SenderReputationAnalysis
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1566.001: mitigated, no TESTED_BY evidence

## fld:dr-rte.fallback-404 (heat 0.00, gap rank 130)
- technique: T1564.010 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1564.010: no defense mapped — outstanding

## fld:dr-rte.items (heat 0.00, gap rank 131)
- technique: T1194 — heatmap 0.00
- capec: none mapped
- cwe: CWE-502
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1194: no defense mapped — outstanding

## fld:dr-rte.items-id (heat 0.50, gap rank 132)
- technique: T1195 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:AssetVulnerabilityEnumeration
- defense: d3f:HardwareComponentInventory
- defense: d3f:RadiationHardening
- defense: d3f:RestoreSoftware
- defense: d3f:SoftwareInventory
- defense: d3f:SoftwareUpdate
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1195: mitigated, no TESTED_BY evidence

## fld:dr-rte.server-health (heat 0.50, gap rank 133)
- technique: T1564.009 — heatmap 0.50
- capec: none mapped
- cwe: CWE-285
- defense: d3f:FileFormatVerification
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1564.009: mitigated, no TESTED_BY evidence

## fld:dr-rte.server-info (heat 0.50, gap rank 134)
- technique: T1564.008 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationConfigurationHardening
- defense: d3f:ConfigurationInventory
- defense: d3f:DisableRemoteAccess
- defense: d3f:RestoreConfiguration
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1564.008: mitigated, no TESTED_BY evidence

## fld:dr-rte.server-ping (heat 0.50, gap rank 135)
- technique: T1564.007 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DataInventory
- defense: d3f:DecoyFile
- defense: d3f:DynamicAnalysis
- defense: d3f:EmulatedFileAnalysis
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreFile
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1564.007: mitigated, no TESTED_BY evidence

## fld:dr-schema.system-ddl (heat 0.50, gap rank 136)
- technique: T1571 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:OutboundTrafficFiltering
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RelayPatternAnalysis
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1571: mitigated, no TESTED_BY evidence

## fld:dr-store.repositories (heat 0.50, gap rank 137)
- technique: T1572 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:OutboundTrafficFiltering
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RelayPatternAnalysis
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1572: mitigated, no TESTED_BY evidence

## fld:dr-web.console (heat 0.00, gap rank 138)
- technique: T1569.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1569.001: no defense mapped — outstanding

## fld:dro-deploy.adapters (heat 0.50, gap rank 139)
- technique: T1574.002 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreFile
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1574.002: mitigated, no TESTED_BY evidence

## fld:dro-deploy.driver (heat 0.50, gap rank 140)
- technique: T1574.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreFile
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1574.001: mitigated, no TESTED_BY evidence

## fld:ep-cli.experiment-status (heat 0.00, gap rank 141)
- technique: T1608.006 — heatmap 0.00
- capec: none mapped
- cwe: CWE-20
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1608.006: no defense mapped — outstanding

## fld:ep-cli.spec-living (heat 0.00, gap rank 142)
- technique: T1608.005 — heatmap 0.00
- capec: none mapped
- cwe: CWE-20
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1608.005: no defense mapped — outstanding

## fld:ep-data.loader (heat 0.50, gap rank 143)
- technique: T1614 — heatmap 0.50
- capec: none mapped
- cwe: CWE-22
- cwe: CWE-20
- defense: d3f:ConfigurationInventory
- defense: d3f:DataInventory
- defense: d3f:RestoreConfiguration
- defense: d3f:RestoreDatabase
- defense: d3f:SystemConfigurationPermissions
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1614: mitigated, no TESTED_BY evidence

## fld:eph.helix-dangling (heat 0.50, gap rank 144)
- technique: T1619 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:DiskEncryption
- defense: d3f:DiskErasure
- defense: d3f:DiskFormatting
- defense: d3f:Hardware-basedWriteProtection
- defense: d3f:HardwareComponentInventory
- defense: d3f:RadiationHardening
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1619: mitigated, no TESTED_BY evidence

## fld:eph.helix-gate (heat 0.50, gap rank 145)
- technique: T1615 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:AccessModeling
- defense: d3f:ConfigurationInventory
- defense: d3f:NetworkTrafficPolicyMapping
- defense: d3f:RestoreConfiguration
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1615: mitigated, no TESTED_BY evidence

## fld:eph.publish-rails (heat 0.50, gap rank 146)
- technique: T1621 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:Application-basedProcessIsolation
- defense: d3f:Hardware-basedProcessIsolation
- defense: d3f:HostReboot
- defense: d3f:HostShutdown
- defense: d3f:Kernel-basedProcessIsolation
- defense: d3f:ProcessLineageAnalysis
- defense: d3f:ProcessSelf-ModificationDetection
- defense: d3f:ProcessSpawnAnalysis
- defense: d3f:ProcessSuspension
- defense: d3f:ProcessTermination
- defense: d3f:SystemCallFiltering
- defense: d3f:WebSessionAccessMediation
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1621: mitigated, no TESTED_BY evidence

## fld:mitred-cli.ingest-options (heat 0.50, gap rank 147)
- technique: T1016.002 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:DynamicAnalysis
- defense: d3f:EmulatedFileAnalysis
- defense: d3f:ExecutableAllowlisting
- defense: d3f:ExecutableDenylisting
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:Hardware-basedProcessIsolation
- defense: d3f:LocalFilePermissions
- defense: d3f:ProcessSpawnAnalysis
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreFile
- defense: d3f:SystemCallAnalysis
- defense: d3f:SystemCallFiltering
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1016.002: mitigated, no TESTED_BY evidence

## fld:mitred-cli.report-options (heat 0.00, gap rank 148)
- technique: T1684.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1684.002: no defense mapped — outstanding

## fld:mitred-config.toml-loader (heat 0.50, gap rank 149)
- technique: T1033 — heatmap 0.50
- capec: none mapped
- cwe: CWE-20
- defense: d3f:Application-basedProcessIsolation
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DataInventory
- defense: d3f:DecoyFile
- defense: d3f:DomainTrustPolicy
- defense: d3f:ExecutableAllowlisting
- defense: d3f:ExecutableDenylisting
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:Hardware-basedProcessIsolation
- defense: d3f:HostReboot
- defense: d3f:HostShutdown
- defense: d3f:Kernel-basedProcessIsolation
- defense: d3f:LocalFilePermissions
- defense: d3f:ProcessLineageAnalysis
- defense: d3f:ProcessSegmentExecutionPrevention
- defense: d3f:ProcessSelf-ModificationDetection
- defense: d3f:ProcessSpawnAnalysis
- defense: d3f:ProcessSuspension
- defense: d3f:ProcessTermination
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreDatabase
- defense: d3f:RestoreFile
- defense: d3f:SegmentAddressOffsetRandomization
- defense: d3f:SystemCallAnalysis
- defense: d3f:SystemCallFiltering
- defense: d3f:WebSessionAccessMediation
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1033: mitigated, no TESTED_BY evidence

## fld:mitred-ingest.stix-parser (heat 0.50, gap rank 150)
- technique: T1018 — heatmap 0.50
- capec: none mapped
- cwe: CWE-502
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:ExecutableAllowlisting
- defense: d3f:ExecutableDenylisting
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:Hardware-basedProcessIsolation
- defense: d3f:LocalFilePermissions
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProcessSpawnAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:RestoreFile
- defense: d3f:SystemCallAnalysis
- defense: d3f:SystemCallFiltering
- defense: d3f:SystemFileAnalysis
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1018: mitigated, no TESTED_BY evidence

## fld:mitred-matchgorithm.rng-assignment (heat 0.00, gap rank 151)
- technique: T1046 — heatmap 0.00
- capec: none mapped
- cwe: CWE-338
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1046: no defense mapped — outstanding

## fld:mitred-scanners.runner-shell (heat 0.50, gap rank 152)
- technique: T1053.001 — heatmap 0.50
- capec: none mapped
- cwe: CWE-78
- defense: d3f:Application-basedProcessIsolation
- defense: d3f:ExecutableAllowlisting
- defense: d3f:ExecutableDenylisting
- defense: d3f:Hardware-basedProcessIsolation
- defense: d3f:HostReboot
- defense: d3f:HostShutdown
- defense: d3f:Kernel-basedProcessIsolation
- defense: d3f:ProcessLineageAnalysis
- defense: d3f:ProcessSelf-ModificationDetection
- defense: d3f:ProcessSpawnAnalysis
- defense: d3f:ProcessSuspension
- defense: d3f:ProcessTermination
- defense: d3f:ScheduledJobAnalysis
- defense: d3f:SystemCallAnalysis
- defense: d3f:SystemCallFiltering
- defense: d3f:SystemDaemonMonitoring
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1053.001: mitigated, no TESTED_BY evidence

## fld:mitred-serve.fallback (heat 0.00, gap rank 153)
- technique: T1685.006 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1685.006: no defense mapped — outstanding

## fld:mitred-serve.findings (heat 0.00, gap rank 154)
- technique: T1685.003 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1685.003: no defense mapped — outstanding

## fld:mitred-serve.healthz (heat 0.00, gap rank 155)
- technique: T1685.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1685.001: no defense mapped — outstanding

## fld:mitred-serve.heat (heat 0.00, gap rank 156)
- technique: T1685.005 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1685.005: no defense mapped — outstanding

## fld:mitred-serve.ingest-findings (heat 0.00, gap rank 157)
- technique: T1685.004 — heatmap 0.00
- capec: none mapped
- cwe: CWE-502
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1685.004: no defense mapped — outstanding

## fld:mitred-serve.interchange-summary (heat 0.00, gap rank 158)
- technique: T1685.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1685.002: no defense mapped — outstanding

## fld:thesix.contract-plane (heat 0.00, gap rank 159)
- technique: T1602 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1602: no defense mapped — outstanding

## fld:thesix.contract-toml (heat 0.00, gap rank 160)
- technique: T1602.001 — heatmap 0.00
- capec: none mapped
- cwe: CWE-20
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1602.001: no defense mapped — outstanding

## fld:thesix.data-plane (heat 0.00, gap rank 161)
- technique: T1601.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1601.001: no defense mapped — outstanding

## fld:thesix.secure-plane (heat 0.00, gap rank 162)
- technique: T1601.002 — heatmap 0.00
- capec: none mapped
- cwe: CWE-798
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1601.002: no defense mapped — outstanding

## pol:daf-one-authority (heat 0.00, gap rank 163)
- technique: T1593.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1593.001: no defense mapped — outstanding

## pol:dr-auth-gate (heat 0.50, gap rank 164)
- technique: T1573.002 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:CertificateAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:OutboundTrafficFiltering
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RelayPatternAnalysis
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:RestoreFile
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1573.002: mitigated, no TESTED_BY evidence

## pol:eph-spec-and-go (heat 0.00, gap rank 165)
- technique: T1647 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1647: no defense mapped — outstanding

## pol:self-scan-guardrails (heat 0.00, gap rank 166)
- technique: T1685.007 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1685.007: no defense mapped — outstanding

## rel:agents-application (heat 0.00, gap rank 167)
- technique: T1600 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1600: no defense mapped — outstanding

## rel:agents-core (heat 0.00, gap rank 168)
- technique: T1600.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1600.001: no defense mapped — outstanding

## rel:agents-repository (heat 0.00, gap rank 169)
- technique: T1600.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1600.002: no defense mapped — outstanding

## rel:algorithms-core (heat 0.00, gap rank 170)
- technique: T1595.003 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1595.003: no defense mapped — outstanding

## rel:app-thesix (heat 0.00, gap rank 171)
- technique: T1594 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1594: no defense mapped — outstanding

## rel:application-core (heat 0.00, gap rank 172)
- technique: T1596.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1596.002: no defense mapped — outstanding

## rel:application-crypto (heat 0.00, gap rank 173)
- technique: T1596.003 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1596.003: no defense mapped — outstanding

## rel:application-repository (heat 0.00, gap rank 174)
- technique: T1596.004 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1596.004: no defense mapped — outstanding

## rel:cache-thesix (heat 0.50, gap rank 175)
- technique: T1666 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ConfigurationInventory
- defense: d3f:RestoreConfiguration
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1666: mitigated, no TESTED_BY evidence

## rel:cli-core (heat 0.00, gap rank 176)
- technique: T1648 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1648: no defense mapped — outstanding

## rel:cli-data (heat 0.00, gap rank 177)
- technique: T1652 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1652: no defense mapped — outstanding

## rel:cli-evaluation (heat 0.00, gap rank 178)
- technique: T1653 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1653: no defense mapped — outstanding

## rel:cli-filter (heat 0.50, gap rank 179)
- technique: T1649 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:AssetVulnerabilityEnumeration
- defense: d3f:Certificate-basedAuthentication
- defense: d3f:CertificateAnalysis
- defense: d3f:CertificatePinning
- defense: d3f:CertificateRotation
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreFile
- defense: d3f:RestoreSoftware
- defense: d3f:ServiceBinaryVerification
- defense: d3f:SoftwareInventory
- defense: d3f:SoftwareUpdate
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1649: mitigated, no TESTED_BY evidence

## rel:cli-montecarlo (heat 0.00, gap rank 180)
- technique: T1650 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1650: no defense mapped — outstanding

## rel:cli-pipeline (heat 0.00, gap rank 181)
- technique: T1654 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1654: no defense mapped — outstanding

## rel:cli-policy (heat 0.00, gap rank 182)
- technique: T1651 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1651: no defense mapped — outstanding

## rel:cli-thesix (heat 0.00, gap rank 183)
- technique: T1656 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1656: no defense mapped — outstanding

## rel:config-core (heat 0.00, gap rank 184)
- technique: T1686 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1686: no defense mapped — outstanding

## rel:core-crypto (heat 0.00, gap rank 185)
- technique: T1595.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1595.002: no defense mapped — outstanding

## rel:core-thesix (heat 0.00, gap rank 186)
- technique: T1593.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1593.002: no defense mapped — outstanding

## rel:crypto-thesix (heat 0.00, gap rank 187)
- technique: T1593.003 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1593.003: no defense mapped — outstanding

## rel:d-agents-core (heat 0.50, gap rank 188)
- technique: T1574.004 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreFile
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1574.004: mitigated, no TESTED_BY evidence

## rel:d-api-auth (heat 0.50, gap rank 189)
- technique: T1574.006 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreFile
- defense: d3f:SystemFileAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1574.006: mitigated, no TESTED_BY evidence

## rel:d-api-core (heat 0.50, gap rank 190)
- technique: T1574.005 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:AssetVulnerabilityEnumeration
- defense: d3f:RestoreSoftware
- defense: d3f:ServiceBinaryVerification
- defense: d3f:SoftwareInventory
- defense: d3f:SoftwareUpdate
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1574.005: mitigated, no TESTED_BY evidence

## rel:d-api-db (heat 0.50, gap rank 191)
- technique: T1574.007 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:DynamicAnalysis
- defense: d3f:EmulatedFileAnalysis
- defense: d3f:ExecutableAllowlisting
- defense: d3f:ExecutableDenylisting
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreFile
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1574.007: mitigated, no TESTED_BY evidence

## rel:d-api-mcp (heat 0.50, gap rank 192)
- technique: T1574.012 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ConfigurationInventory
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreConfiguration
- defense: d3f:RestoreFile
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1574.012: mitigated, no TESTED_BY evidence

## rel:d-api-permissions (heat 0.50, gap rank 193)
- technique: T1574.008 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:DynamicAnalysis
- defense: d3f:EmulatedFileAnalysis
- defense: d3f:ExecutableAllowlisting
- defense: d3f:ExecutableDenylisting
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreFile
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1574.008: mitigated, no TESTED_BY evidence

## rel:d-api-query (heat 0.50, gap rank 194)
- technique: T1574.009 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ContentFiltering
- defense: d3f:ContentModification
- defense: d3f:ContentQuarantine
- defense: d3f:DecoyFile
- defense: d3f:DynamicAnalysis
- defense: d3f:EmulatedFileAnalysis
- defense: d3f:ExecutableAllowlisting
- defense: d3f:ExecutableDenylisting
- defense: d3f:FileAnalysis
- defense: d3f:FileEncryption
- defense: d3f:FileEviction
- defense: d3f:FileIntegrityMonitoring
- defense: d3f:LocalFilePermissions
- defense: d3f:RemoteFileAccessMediation
- defense: d3f:RestoreFile
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1574.009: mitigated, no TESTED_BY evidence

## rel:d-api-schema (heat 0.50, gap rank 195)
- technique: T1574.010 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:AssetVulnerabilityEnumeration
- defense: d3f:RestoreSoftware
- defense: d3f:ServiceBinaryVerification
- defense: d3f:SoftwareInventory
- defense: d3f:SoftwareUpdate
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1574.010: mitigated, no TESTED_BY evidence

## rel:d-api-web (heat 0.50, gap rank 196)
- technique: T1574.011 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ConfigurationInventory
- defense: d3f:ContentQuarantine
- defense: d3f:RestoreConfiguration
- defense: d3f:SystemInitConfigAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1574.011: mitigated, no TESTED_BY evidence

## rel:d-auth-core (heat 0.00, gap rank 197)
- technique: T1574.013 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1574.013: no defense mapped — outstanding

## rel:d-auth-db (heat 0.00, gap rank 198)
- technique: T1574.014 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1574.014: no defense mapped — outstanding

## rel:d-exthost-agents (heat 0.00, gap rank 199)
- technique: T1578.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1578.001: no defense mapped — outstanding

## rel:d-exthost-core (heat 0.50, gap rank 200)
- technique: T1578 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ConfigurationInventory
- defense: d3f:EndpointHealthBeacon
- defense: d3f:LogicalLinkMapping
- defense: d3f:NetworkNodeInventory
- defense: d3f:PhysicalLinkMapping
- defense: d3f:RestoreConfiguration
- defense: d3f:RestoreNetworkAccess
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1578: mitigated, no TESTED_BY evidence

## rel:d-exthost-store (heat 0.50, gap rank 201)
- technique: T1578.002 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ConfigurationInventory
- defense: d3f:EndpointHealthBeacon
- defense: d3f:LogicalLinkMapping
- defense: d3f:NetworkNodeInventory
- defense: d3f:PhysicalLinkMapping
- defense: d3f:RestoreConfiguration
- defense: d3f:RestoreNetworkAccess
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1578.002: mitigated, no TESTED_BY evidence

## rel:d-flows-core (heat 0.50, gap rank 202)
- technique: T1578.003 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ConfigurationInventory
- defense: d3f:EndpointHealthBeacon
- defense: d3f:LogicalLinkMapping
- defense: d3f:NetworkNodeInventory
- defense: d3f:PhysicalLinkMapping
- defense: d3f:RestoreConfiguration
- defense: d3f:RestoreNetworkAccess
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1578.003: mitigated, no TESTED_BY evidence

## rel:d-flows-store (heat 0.50, gap rank 203)
- technique: T1578.004 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ConfigurationInventory
- defense: d3f:EndpointHealthBeacon
- defense: d3f:LogicalLinkMapping
- defense: d3f:NetworkNodeInventory
- defense: d3f:PhysicalLinkMapping
- defense: d3f:RestoreConfiguration
- defense: d3f:RestoreNetworkAccess
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1578.004: mitigated, no TESTED_BY evidence

## rel:d-mcp-auth (heat 0.50, gap rank 204)
- technique: T1578.005 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ConfigurationInventory
- defense: d3f:RestoreConfiguration
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1578.005: mitigated, no TESTED_BY evidence

## rel:d-mcp-core (heat 0.00, gap rank 205)
- technique: T1580 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1580: no defense mapped — outstanding

## rel:d-mcp-db (heat 0.00, gap rank 206)
- technique: T1583 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1583: no defense mapped — outstanding

## rel:d-mcp-permissions (heat 0.00, gap rank 207)
- technique: T1583.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1583.001: no defense mapped — outstanding

## rel:d-mcp-store (heat 0.00, gap rank 208)
- technique: T1583.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1583.002: no defense mapped — outstanding

## rel:d-permissions-core (heat 0.00, gap rank 209)
- technique: T1583.003 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1583.003: no defense mapped — outstanding

## rel:d-permissions-db (heat 0.00, gap rank 210)
- technique: T1583.004 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1583.004: no defense mapped — outstanding

## rel:d-query-core (heat 0.00, gap rank 211)
- technique: T1583.005 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1583.005: no defense mapped — outstanding

## rel:d-query-db (heat 0.00, gap rank 212)
- technique: T1583.006 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1583.006: no defense mapped — outstanding

## rel:d-query-permissions (heat 0.00, gap rank 213)
- technique: T1583.007 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1583.007: no defense mapped — outstanding

## rel:d-query-schema (heat 0.00, gap rank 214)
- technique: T1583.008 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1583.008: no defense mapped — outstanding

## rel:d-router-core (heat 0.00, gap rank 215)
- technique: T1584.003 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1584.003: no defense mapped — outstanding

## rel:d-schema-cache (heat 0.00, gap rank 216)
- technique: T1584 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1584: no defense mapped — outstanding

## rel:d-schema-db (heat 0.00, gap rank 217)
- technique: T1584.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1584.001: no defense mapped — outstanding

## rel:d-store-core (heat 0.00, gap rank 218)
- technique: T1584.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1584.002: no defense mapped — outstanding

## rel:d-web-core (heat 0.00, gap rank 219)
- technique: T1584.004 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1584.004: no defense mapped — outstanding

## rel:d-xtask-auth (heat 0.00, gap rank 220)
- technique: T1584.005 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1584.005: no defense mapped — outstanding

## rel:d-xtask-db (heat 0.00, gap rank 221)
- technique: T1584.006 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1584.006: no defense mapped — outstanding

## rel:d-xtask-schema (heat 0.00, gap rank 222)
- technique: T1584.007 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1584.007: no defense mapped — outstanding

## rel:data-cache (heat 0.00, gap rank 223)
- technique: T1657 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1657: no defense mapped — outstanding

## rel:data-core (heat 0.50, gap rank 224)
- technique: T1567.003 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:OutboundTrafficFiltering
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RelayPatternAnalysis
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1567.003: mitigated, no TESTED_BY evidence

## rel:data-thesix (heat 0.00, gap rank 225)
- technique: T1665 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1665: no defense mapped — outstanding

## rel:economics-config (heat 0.00, gap rank 226)
- technique: T1698 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1698: no defense mapped — outstanding

## rel:economics-core (heat 0.00, gap rank 227)
- technique: T1697 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1697: no defense mapped — outstanding

## rel:evaluation-core (heat 0.00, gap rank 228)
- technique: T1672 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1672: no defense mapped — outstanding

## rel:evaluation-data (heat 0.00, gap rank 229)
- technique: T1673 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1673: no defense mapped — outstanding

## rel:evaluation-montecarlo (heat 0.00, gap rank 230)
- technique: T1674 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1674: no defense mapped — outstanding

## rel:evaluation-policy (heat 0.00, gap rank 231)
- technique: T1675 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1675: no defense mapped — outstanding

## rel:ffi-algorithms (heat 0.00, gap rank 232)
- technique: T1598.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1598.002: no defense mapped — outstanding

## rel:ffi-application (heat 0.00, gap rank 233)
- technique: T1598.003 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1598.003: no defense mapped — outstanding

## rel:ffi-core (heat 0.00, gap rank 234)
- technique: T1598.004 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1598.004: no defense mapped — outstanding

## rel:ffi-crypto (heat 0.00, gap rank 235)
- technique: T1599 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1599: no defense mapped — outstanding

## rel:ffi-repository (heat 0.00, gap rank 236)
- technique: T1599.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1599.001: no defense mapped — outstanding

## rel:filter-core (heat 0.00, gap rank 237)
- technique: T1677 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1677: no defense mapped — outstanding

## rel:gates-config (heat 0.00, gap rank 238)
- technique: T1696.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1696.002: no defense mapped — outstanding

## rel:gates-core (heat 0.00, gap rank 239)
- technique: T1696.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1696.001: no defense mapped — outstanding

## rel:geometry-core (heat 0.00, gap rank 240)
- technique: T1678 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1678: no defense mapped — outstanding

## rel:geometry-montecarlo (heat 0.00, gap rank 241)
- technique: T1679 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1679: no defense mapped — outstanding

## rel:graph-config (heat 0.00, gap rank 242)
- technique: T1689 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1689: no defense mapped — outstanding

## rel:graph-core (heat 0.00, gap rank 243)
- technique: T1688 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1688: no defense mapped — outstanding

## rel:http-application (heat 0.00, gap rank 244)
- technique: T1597.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1597.001: no defense mapped — outstanding

## rel:http-core (heat 0.00, gap rank 245)
- technique: T1597.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1597.002: no defense mapped — outstanding

## rel:http-crypto (heat 0.00, gap rank 246)
- technique: T1598 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1598: no defense mapped — outstanding

## rel:http-messaging (heat 0.00, gap rank 247)
- technique: T1598.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1598.001: no defense mapped — outstanding

## rel:ingest-config (heat 0.00, gap rank 248)
- technique: T1687 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1687: no defense mapped — outstanding

## rel:ingest-core (heat 0.00, gap rank 249)
- technique: T1686.003 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1686.003: no defense mapped — outstanding

## rel:matchgorithm-core (heat 0.00, gap rank 250)
- technique: T1690 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1690: no defense mapped — outstanding

## rel:matchgorithm-ingest (heat 0.00, gap rank 251)
- technique: T1696 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1696: no defense mapped — outstanding

## rel:messaging-crypto (heat 0.00, gap rank 252)
- technique: T1596.005 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1596.005: no defense mapped — outstanding

## rel:messaging-resilience (heat 0.00, gap rank 253)
- technique: T1597 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1597: no defense mapped — outstanding

## rel:messaging-thesix (heat 0.00, gap rank 254)
- technique: T1595 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1595: no defense mapped — outstanding

## rel:montecarlo-core (heat 0.00, gap rank 255)
- technique: T1680 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1680: no defense mapped — outstanding

## rel:montecarlo-filter (heat 0.00, gap rank 256)
- technique: T1681 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1681: no defense mapped — outstanding

## rel:osintdb-dafcore (heat 0.00, gap rank 257)
- technique: T1671 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1671: no defense mapped — outstanding

## rel:pipeline-montecarlo (heat 0.00, gap rank 258)
- technique: T1667 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1667: no defense mapped — outstanding

## rel:pipeline-osintdb (heat 0.00, gap rank 259)
- technique: T1668 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1668: no defense mapped — outstanding

## rel:pipeline-thesix (heat 0.50, gap rank 260)
- technique: T1567.004 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:ApplicationProtocolCommandAnalysis
- defense: d3f:Client-serverPayloadProfiling
- defense: d3f:NetworkTrafficCommunityDeviation
- defense: d3f:NetworkTrafficFiltering
- defense: d3f:NetworkTrafficSignatureAnalysis
- defense: d3f:OutboundTrafficFiltering
- defense: d3f:PerHostDownload-UploadRatioAnalysis
- defense: d3f:ProtocolMetadataAnomalyDetection
- defense: d3f:RelayPatternAnalysis
- defense: d3f:RemoteTerminalSessionDetection
- defense: d3f:UserGeolocationLogonPatternAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1567.004: mitigated, no TESTED_BY evidence

## rel:policy-core (heat 0.00, gap rank 261)
- technique: T1682 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1682: no defense mapped — outstanding

## rel:policy-montecarlo (heat 0.00, gap rank 262)
- technique: T1683 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1683: no defense mapped — outstanding

## rel:report-core (heat 0.00, gap rank 263)
- technique: T1699 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1699: no defense mapped — outstanding

## rel:report-economics (heat 0.00, gap rank 264)
- technique: T1700 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1700: no defense mapped — outstanding

## rel:repository-core (heat 0.00, gap rank 265)
- technique: T1596 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1596: no defense mapped — outstanding

## rel:scanners-config (heat 0.00, gap rank 266)
- technique: T1686.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1686.002: no defense mapped — outstanding

## rel:scanners-core (heat 0.00, gap rank 267)
- technique: T1686.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1686.001: no defense mapped — outstanding

## rel:six-core (heat 0.00, gap rank 268)
- technique: T1596.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1596.001: no defense mapped — outstanding

## rel:six-thesix (heat 0.00, gap rank 269)
- technique: T1595.001 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1595.001: no defense mapped — outstanding

## rel:xtask-thesix (heat 0.00, gap rank 270)
- technique: T1602.002 — heatmap 0.00
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1602.002: no defense mapped — outstanding

## Coverage honesty (computed)

- techniques in surface: 270
- test-covered: 0
- defense-mitigated: 84
- D3FEND coverage: 31.1% computed (84/270 surface techniques countered by >= 1 defense) — a computed figure, not a claim
- contracts: mitred.heatmap.v1 heatmap vectors, mitred.interchange.v1 interchange, mitred.findings.v1 findings

---

# MITRE risk-financial report — Ardmore Regional Health Data Centre — the directus example (the healthcare-DC framing priced over the cross-corpus union surfaces) (ECONOMIC-GATES wave)

- tenant: NIS2 sector health — CER critical entity: yes — markets: EMEA, ASEAN — currency EUR
- regimes (declared): NIS2, CER, GDPR — binding: NIS2 | Art.23(3) final report | 720 h = 30 days
- front-load clock: 24 h (earliest applicable notice) — schedule horizon: 30 days
- ontology: 6 techniques / 2 weaknesses / 6 defenses / 2 patterns — CVSS correlation: 2 correlated / 2 unresolved
- run of record: seed 42 (splitmix64) — paths 100000 × 2 per surface — convergence tolerance 0.05
- matchgorithm↔economics coupling: 3 tiers, seed 42 (shared splitmix64 pin), second-opinion divergence threshold > 0.2 — 19 findings rows / 0 TESTED_BY edges
- tiering record (k-means fit): Lloyd iterations 2, converged true, inertia 0.500000 — tier order by mean telemetry exposure [0, 1, 2]

- provenance: GRC tenant fixture: Ardmore Regional Health Data Centre — the directus example (the healthcare-DC framing priced over the cross-corpus union surfaces) (mitred.econ.tenant/v1) — authored fixture — MAP-RENDERER wave cross-corpus rerun (2026-12-16); the healthcare-DC framing (fixtures/econ/healthcare-dc.toml) applied to the committed cross-corpus union surfaces; cwes/techniques cited per row from the union interchange + union report + scanner ledgers; loss inputs are calibration placeholders
- provenance: regulation-deadlines.toml (the mitred regulation registry) (mitred.econ.deadlines/v1) — living.toml [[frameworks]] rows (2026-12-15) + docs/economics.md market tables (verified 2026-12-10) — NOT legal advice
- provenance: authored sample for the ECONOMIC-GATES wave (2026-12-15) — NVD CVE API 2.0 response shape; live-feed retrieval is the documented follow-up (docs/economics.md) (NVD CVE API 2.0 shape) — sample data, MIT; NVD and CVSS are NIST/FIRST work — attribution rules per docs/sources.md
- provenance: FIRST CVSS specifications (v3.1 + v4.0) — qualitative scales verified against the FIRST rating tables; scores are NVD/CNA published values
- provenance: mitred-matchgorithm analytics (kmeans/boosting/heatmap) × mitred-economics (AC/BSM) (MATCHGOITHM-AC wave, 2026-12-15) — first-approximation coupling — risk-driven urgency, not a full causal model; the tier feature geometry and severity ladder are the analytics suite's identical code paths

## Surface: daf-abi-lane (asset, criticality 4) — asset 840000.00 EUR, cutover 56000.00

### severity (CVSS v3.1 + v4.0)

- no correlated CVE lands on this surface (no CWE overlap) — recorded, never invented
- distribution: 0 CVE(s) — mean -0.00 (NONE) median 0.00 max 0.00

### loss curve (quarter, EUR) — ALE ≤ asset gate: PASS

- mean quarterly 29215.41 (SE ±49.44) — ALE annualized 116861.63 — asset 840000.00
- percentiles: P50 25410.26 | P90 40688.95 | P95 49299.74 | P99 73874.50
- exceedance (loss ≥ x): ≥30000: 0.2782, ≥60000: 0.0236, ≥150000: 0.0003, ≥300000: 0.0000
- lognormal fit (method of moments): μln 10.216608 σln 0.362888 (reporting lens — the simulated percentiles stay the curve)
- provenance: FAIR-U loss model (mitred-quantify convention), quarter horizon (mitred.econ/v1) — calibration placeholder — tenant-owned distributions; provenance on every number

### BSM delay option (pricing analogy — declared assumptions)

- S 29215.41 (quarterly expected exposure) | K 56000.00 (cutover) | T 0.0821 y | premium 2.11 (Δ 0.0013, vega 35.7640)
- Black-76 premium 2.11 — implied vol 0.7258 (input 0.7258)
- second opinion (matchgorithm GBDT over telemetry exposure): unavailable (no telemetry to price against the MC ALE 29215.41 here) — [UNAVAILABLE], the opinion declines rather than pricing an invented floor
- second opinion n/a — the GBDT telemetry assigns no positive loss here; the opinion declines honestly rather than pricing an invented floor
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.2368)

- urgency multiplier u = 2.00 (derived): derived from the k-means risk tier (tier 0 of 3, rank 0 by mean telemetry exposure) — bounded scaling [0.5, 2]
- matchgorithm tier: cluster 0 (of 3) — rank 0 by mean telemetry exposure
| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 6159.37 | 23056.04 | 2489.07 | 22.11 |
| 2 | 4860.82 | 18195.22 | 1550.18 | 17.45 |
| 3 | 3836.04 | 14359.19 | 965.45 | 13.77 |
| 4 | 3027.30 | 11331.88 | 601.28 | 10.87 |
| 5 | 2389.08 | 8942.81 | 374.48 | 8.58 |
| 6 | 1885.40 | 7057.40 | 233.22 | 6.77 |
| 7 | 1487.92 | 5569.48 | 145.25 | 5.34 |
| 8 | 1174.24 | 4395.24 | 90.46 | 4.21 |
| 9 | 926.69 | 3468.55 | 56.34 | 3.33 |
| 10 | 731.34 | 2737.21 | 35.09 | 2.62 |
| 11 | 577.18 | 2160.04 | 21.86 | 2.07 |
| 12 | 455.52 | 1704.52 | 13.61 | 1.63 |
| 13 | 359.52 | 1345.00 | 8.48 | 1.29 |
| 14 | 283.77 | 1061.23 | 5.28 | 1.02 |
| 15 | 224.00 | 837.24 | 3.29 | 0.80 |
| 16 | 176.84 | 660.40 | 2.05 | 0.63 |
| 17 | 139.65 | 520.75 | 1.28 | 0.50 |
| 18 | 110.32 | 410.43 | 0.80 | 0.39 |
| 19 | 87.20 | 323.23 | 0.50 | 0.31 |
| 20 | 69.00 | 254.24 | 0.31 | 0.24 |
| 21 | 54.68 | 199.56 | 0.20 | 0.19 |
| 22 | 43.44 | 156.13 | 0.12 | 0.15 |
| 23 | 34.64 | 121.48 | 0.08 | 0.12 |
| 24 | 27.80 | 93.68 | 0.05 | 0.09 |
| 25 | 22.53 | 71.16 | 0.03 | 0.07 |
| 26 | 18.52 | 52.64 | 0.02 | 0.05 |
| 27 | 15.55 | 37.09 | 0.02 | 0.04 |
| 28 | 13.46 | 23.62 | 0.01 | 0.02 |
| 29 | 12.13 | 11.49 | 0.01 | 0.01 |
| 30 | 11.49 | 0.00 | 0.01 | 0.00 |

- totals: disruption 6598.84 + accrual 104.67 = schedule cost 6703.52 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 56000.00 (A), deadline 56840.44 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- none: every mapped defense's control is already in force at the tenant

### cost breakdown (cents-exact)

- mitigation disruption: 6598.84
- exposure accrual (while executing): 104.67
- surface schedule cost: 6703.51 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 735.77

## Surface: daf-tls-edge (service, criticality 5) — asset 720000.00 EUR, cutover 50000.00

### severity (CVSS v3.1 + v4.0)

- no correlated CVE lands on this surface (no CWE overlap) — recorded, never invented
- distribution: 0 CVE(s) — mean -0.00 (NONE) median 0.00 max 0.00

### loss curve (quarter, EUR) — ALE ≤ asset gate: PASS

- mean quarterly 21841.42 (SE ±26.74) — ALE annualized 87365.67 — asset 720000.00
- percentiles: P50 19831.73 | P90 28333.20 | P95 32937.85 | P99 45711.50
- exceedance (loss ≥ x): ≥26000: 0.1465, ≥52000: 0.0050, ≥130000: 0.0000, ≥260000: 0.0000
- lognormal fit (method of moments): μln 9.956017 σln 0.266631 (reporting lens — the simulated percentiles stay the curve)
- provenance: FAIR-U loss model (mitred-quantify convention), quarter horizon (mitred.econ/v1) — calibration placeholder — tenant-owned distributions; provenance on every number

### BSM delay option (pricing analogy — declared assumptions)

- S 21841.42 (quarterly expected exposure) | K 50000.00 (cutover) | T 0.0821 y | premium 0.00 (Δ 0.0000, vega 0.0017)
- Black-76 premium 0.00 — implied vol 0.5333 (input 0.5333)
- second opinion (matchgorithm GBDT over telemetry exposure): unavailable (no telemetry to price against the MC ALE 21841.42 here) — [UNAVAILABLE], the opinion declines rather than pricing an invented floor
- second opinion n/a — the GBDT telemetry assigns no positive loss here; the opinion declines honestly rather than pricing an invented floor
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.0803)

- urgency multiplier u = 0.50 (derived): derived from the k-means risk tier (tier 2 of 3, rank 2 by mean telemetry exposure) — bounded scaling [0.5, 2]
- matchgorithm tier: cluster 2 (of 3) — rank 2 by mean telemetry exposure
| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 1713.59 | 20127.82 | 307.77 | 16.54 |
| 2 | 1583.79 | 18544.03 | 262.91 | 15.24 |
| 3 | 1464.20 | 17079.83 | 224.70 | 14.04 |
| 4 | 1354.06 | 15725.77 | 192.17 | 12.93 |
| 5 | 1252.65 | 14473.12 | 164.46 | 11.90 |
| 6 | 1159.31 | 13313.81 | 140.87 | 10.94 |
| 7 | 1073.45 | 12240.36 | 120.77 | 10.06 |
| 8 | 994.52 | 11245.84 | 103.67 | 9.24 |
| 9 | 921.99 | 10323.85 | 89.10 | 8.49 |
| 10 | 855.42 | 9468.43 | 76.69 | 7.78 |
| 11 | 794.36 | 8674.07 | 66.14 | 7.13 |
| 12 | 738.42 | 7935.65 | 57.15 | 6.52 |
| 13 | 687.24 | 7248.41 | 49.50 | 5.96 |
| 14 | 640.50 | 6607.91 | 43.00 | 5.43 |
| 15 | 597.89 | 6010.02 | 37.47 | 4.94 |
| 16 | 559.13 | 5450.90 | 32.77 | 4.48 |
| 17 | 523.98 | 4926.92 | 28.78 | 4.05 |
| 18 | 492.20 | 4434.72 | 25.39 | 3.64 |
| 19 | 463.60 | 3971.11 | 22.53 | 3.26 |
| 20 | 438.00 | 3533.12 | 20.11 | 2.90 |
| 21 | 415.21 | 3117.90 | 18.07 | 2.56 |
| 22 | 395.10 | 2722.80 | 16.36 | 2.24 |
| 23 | 377.55 | 2345.25 | 14.94 | 1.93 |
| 24 | 362.42 | 1982.83 | 13.77 | 1.63 |
| 25 | 349.63 | 1633.20 | 12.81 | 1.34 |
| 26 | 339.10 | 1294.10 | 12.05 | 1.06 |
| 27 | 330.76 | 963.34 | 11.47 | 0.79 |
| 28 | 324.54 | 638.80 | 11.04 | 0.53 |
| 29 | 320.42 | 318.37 | 10.76 | 0.26 |
| 30 | 318.37 | 0.00 | 10.62 | 0.00 |

- totals: disruption 2197.83 + accrual 177.82 = schedule cost 2375.65 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 50000.00 (A), deadline 50538.56 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- none: every mapped defense's control is already in force at the tenant

### cost breakdown (cents-exact)

- mitigation disruption: 2197.83
- exposure accrual (while executing): 177.82
- surface schedule cost: 2375.65 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 360.73

## Surface: dr-deploy-rails (service, criticality 3) — asset 460000.00 EUR, cutover 32000.00

### severity (CVSS v3.1 + v4.0)

- no correlated CVE lands on this surface (no CWE overlap) — recorded, never invented
- distribution: 0 CVE(s) — mean -0.00 (NONE) median 0.00 max 0.00

### loss curve (quarter, EUR) — ALE ≤ asset gate: PASS

- mean quarterly 14846.25 (SE ±25.35) — ALE annualized 59384.99 — asset 460000.00
- percentiles: P50 12881.85 | P90 20725.76 | P95 25147.87 | P99 37783.20
- exceedance (loss ≥ x): ≥18000: 0.1618, ≥36000: 0.0123, ≥90000: 0.0001, ≥180000: 0.0000
- lognormal fit (method of moments): μln 9.538521 σln 0.366008 (reporting lens — the simulated percentiles stay the curve)
- provenance: FAIR-U loss model (mitred-quantify convention), quarter horizon (mitred.econ/v1) — calibration placeholder — tenant-owned distributions; provenance on every number

### BSM delay option (pricing analogy — declared assumptions)

- S 14846.25 (quarterly expected exposure) | K 32000.00 (cutover) | T 0.0821 y | premium 0.15 (Δ 0.0002, vega 3.1790)
- Black-76 premium 0.15 — implied vol 0.7320 (input 0.7320)
- second opinion (matchgorithm GBDT over telemetry exposure): unavailable (no telemetry to price against the MC ALE 14846.25 here) — [UNAVAILABLE], the opinion declines rather than pricing an invented floor
- second opinion n/a — the GBDT telemetry assigns no positive loss here; the opinion declines honestly rather than pricing an invented floor
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.0682)

- urgency multiplier u = 0.50 (derived): derived from the k-means risk tier (tier 2 of 3, rank 2 by mean telemetry exposure) — bounded scaling [0.5, 2]
- matchgorithm tier: cluster 2 (of 3) — rank 2 by mean telemetry exposure
| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 1013.36 | 13832.89 | 149.09 | 11.37 |
| 2 | 948.96 | 12883.93 | 130.74 | 10.59 |
| 3 | 888.99 | 11994.93 | 114.74 | 9.86 |
| 4 | 833.16 | 11161.78 | 100.78 | 9.17 |
| 5 | 781.20 | 10380.58 | 88.60 | 8.53 |
| 6 | 732.88 | 9647.70 | 77.98 | 7.93 |
| 7 | 687.97 | 8959.73 | 68.72 | 7.36 |
| 8 | 646.26 | 8313.46 | 60.64 | 6.83 |
| 9 | 607.57 | 7705.90 | 53.59 | 6.33 |
| 10 | 571.70 | 7134.20 | 47.45 | 5.86 |
| 11 | 538.49 | 6595.71 | 42.10 | 5.42 |
| 12 | 507.78 | 6087.93 | 37.43 | 5.00 |
| 13 | 479.45 | 5608.48 | 33.37 | 4.61 |
| 14 | 453.34 | 5155.14 | 29.84 | 4.24 |
| 15 | 429.34 | 4725.80 | 26.76 | 3.88 |
| 16 | 407.34 | 4318.46 | 24.09 | 3.55 |
| 17 | 387.24 | 3931.21 | 21.77 | 3.23 |
| 18 | 368.94 | 3562.27 | 19.76 | 2.93 |
| 19 | 352.36 | 3209.91 | 18.03 | 2.64 |
| 20 | 337.42 | 2872.49 | 16.53 | 2.36 |
| 21 | 324.05 | 2548.44 | 15.25 | 2.09 |
| 22 | 312.19 | 2236.25 | 14.15 | 1.84 |
| 23 | 301.78 | 1934.47 | 13.22 | 1.59 |
| 24 | 292.77 | 1641.70 | 12.44 | 1.35 |
| 25 | 285.13 | 1356.57 | 11.80 | 1.11 |
| 26 | 278.82 | 1077.76 | 11.29 | 0.89 |
| 27 | 273.80 | 803.96 | 10.88 | 0.66 |
| 28 | 270.06 | 533.90 | 10.59 | 0.44 |
| 29 | 267.57 | 266.33 | 10.39 | 0.22 |
| 30 | 266.33 | 0.00 | 10.30 | 0.00 |

- totals: disruption 1282.33 + accrual 131.90 = schedule cost 1414.23 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 32000.00 (A), deadline 32366.07 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- none: every mapped defense's control is already in force at the tenant

### cost breakdown (cents-exact)

- mitigation disruption: 1282.33
- exposure accrual (while executing): 131.90
- surface schedule cost: 1414.23 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 234.17

## Surface: dr-ext-host-seam (service, criticality 4) — asset 520000.00 EUR, cutover 40000.00

### severity (CVSS v3.1 + v4.0)

- no correlated CVE lands on this surface (no CWE overlap) — recorded, never invented
- distribution: 0 CVE(s) — mean -0.00 (NONE) median 0.00 max 0.00

### loss curve (quarter, EUR) — ALE ≤ asset gate: PASS

- mean quarterly 23271.56 (SE ±50.92) — ALE annualized 93086.22 — asset 520000.00
- percentiles: P50 19375.80 | P90 34409.63 | P95 43297.29 | P99 69952.42
- exceedance (loss ≥ x): ≥20000: 0.4557, ≥40000: 0.0634, ≥100000: 0.0026, ≥200000: 0.0001
- lognormal fit (method of moments): μln 9.949338 σln 0.459671 (reporting lens — the simulated percentiles stay the curve)
- provenance: FAIR-U loss model (mitred-quantify convention), quarter horizon (mitred.econ/v1) — calibration placeholder — tenant-owned distributions; provenance on every number

### BSM delay option (pricing analogy — declared assumptions)

- S 23271.56 (quarterly expected exposure) | K 40000.00 (cutover) | T 0.0821 y | premium 59.73 (Δ 0.0278, vega 425.5398)
- Black-76 premium 59.73 — implied vol 0.9193 (input 0.9193)
- second opinion (matchgorithm GBDT over telemetry exposure): unavailable (no telemetry to price against the MC ALE 23271.56 here) — [UNAVAILABLE], the opinion declines rather than pricing an invented floor
- second opinion n/a — the GBDT telemetry assigns no positive loss here; the opinion declines honestly rather than pricing an invented floor
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.1275)

- urgency multiplier u = 0.50 (derived): derived from the k-means risk tier (tier 2 of 3, rank 2 by mean telemetry exposure) — bounded scaling [0.5, 2]
- matchgorithm tier: cluster 2 (of 3) — rank 2 by mean telemetry exposure
| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 2788.90 | 20482.65 | 574.48 | 22.45 |
| 2 | 2455.40 | 18027.25 | 445.30 | 19.76 |
| 3 | 2161.88 | 15865.37 | 345.20 | 17.39 |
| 4 | 1903.56 | 13961.81 | 267.63 | 15.30 |
| 5 | 1676.23 | 12285.59 | 207.53 | 13.46 |
| 6 | 1476.19 | 10809.40 | 160.95 | 11.85 |
| 7 | 1300.19 | 9509.21 | 124.86 | 10.42 |
| 8 | 1145.36 | 8363.85 | 96.89 | 9.17 |
| 9 | 1009.18 | 7354.68 | 75.22 | 8.06 |
| 10 | 889.42 | 6465.25 | 58.43 | 7.09 |
| 11 | 784.16 | 5681.10 | 45.42 | 6.23 |
| 12 | 691.66 | 4989.44 | 35.33 | 5.47 |
| 13 | 610.42 | 4379.03 | 27.52 | 4.80 |
| 14 | 539.12 | 3839.91 | 21.47 | 4.21 |
| 15 | 476.59 | 3363.32 | 16.78 | 3.69 |
| 16 | 421.83 | 2941.48 | 13.14 | 3.22 |
| 17 | 373.94 | 2567.55 | 10.33 | 2.81 |
| 18 | 332.13 | 2235.41 | 8.15 | 2.45 |
| 19 | 295.73 | 1939.68 | 6.46 | 2.13 |
| 20 | 264.15 | 1675.53 | 5.15 | 1.84 |
| 21 | 236.87 | 1438.66 | 4.14 | 1.58 |
| 22 | 213.45 | 1225.21 | 3.37 | 1.34 |
| 23 | 193.50 | 1031.71 | 2.77 | 1.13 |
| 24 | 176.70 | 855.01 | 2.31 | 0.94 |
| 25 | 162.78 | 692.23 | 1.96 | 0.76 |
| 26 | 151.51 | 540.73 | 1.70 | 0.59 |
| 27 | 142.70 | 398.03 | 1.50 | 0.44 |
| 28 | 136.22 | 261.80 | 1.37 | 0.29 |
| 29 | 131.96 | 129.84 | 1.29 | 0.14 |
| 30 | 129.84 | 0.00 | 1.25 | 0.00 |

- totals: disruption 2567.88 + accrual 178.97 = schedule cost 2746.85 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 40000.00 (A), deadline 40765.09 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- none: every mapped defense's control is already in force at the tenant

### cost breakdown (cents-exact)

- mitigation disruption: 2567.88
- exposure accrual (while executing): 178.97
- surface schedule cost: 2746.85 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 586.12

## Surface: dr-flows-ops (service, criticality 4) — asset 680000.00 EUR, cutover 52000.00

### severity (CVSS v3.1 + v4.0)

- no correlated CVE lands on this surface (no CWE overlap) — recorded, never invented
- distribution: 0 CVE(s) — mean -0.00 (NONE) median 0.00 max 0.00

### loss curve (quarter, EUR) — ALE ≤ asset gate: PASS

- mean quarterly 33993.50 (SE ±58.58) — ALE annualized 135974.00 — asset 680000.00
- percentiles: P50 29452.44 | P90 47585.53 | P95 57747.96 | P99 87059.36
- exceedance (loss ≥ x): ≥25000: 0.9410, ≥50000: 0.0842, ≥125000: 0.0020, ≥250000: 0.0000
- lognormal fit (method of moments): μln 10.365811 σln 0.369089 (reporting lens — the simulated percentiles stay the curve)
- provenance: FAIR-U loss model (mitred-quantify convention), quarter horizon (mitred.econ/v1) — calibration placeholder — tenant-owned distributions; provenance on every number

### BSM delay option (pricing analogy — declared assumptions)

- S 33993.50 (quarterly expected exposure) | K 52000.00 (cutover) | T 0.0821 y | premium 75.58 (Δ 0.0293, vega 649.2116)
- Black-76 premium 75.58 — implied vol 0.7382 (input 0.7382)
- second opinion (matchgorithm GBDT over telemetry exposure): unavailable (no telemetry to price against the MC ALE 33993.50 here) — [UNAVAILABLE], the opinion declines rather than pricing an invented floor
- second opinion n/a — the GBDT telemetry assigns no positive loss here; the opinion declines honestly rather than pricing an invented floor
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.2042)

- urgency multiplier u = 0.50 (derived): derived from the k-means risk tier (tier 2 of 3, rank 2 by mean telemetry exposure) — bounded scaling [0.5, 2]
- matchgorithm tier: cluster 2 (of 3) — rank 2 by mean telemetry exposure
| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 6278.89 | 27714.61 | 1774.10 | 37.97 |
| 2 | 5119.15 | 22595.45 | 1179.26 | 30.95 |
| 3 | 4173.63 | 18421.82 | 783.86 | 25.24 |
| 4 | 3402.76 | 15019.06 | 521.04 | 20.57 |
| 5 | 2774.27 | 12244.79 | 346.35 | 16.77 |
| 6 | 2261.88 | 9982.91 | 230.22 | 13.68 |
| 7 | 1844.14 | 8138.77 | 153.04 | 11.15 |
| 8 | 1503.56 | 6635.21 | 101.73 | 9.09 |
| 9 | 1225.91 | 5409.30 | 67.63 | 7.41 |
| 10 | 999.55 | 4409.75 | 44.96 | 6.04 |
| 11 | 815.02 | 3594.72 | 29.89 | 4.92 |
| 12 | 664.60 | 2930.12 | 19.88 | 4.01 |
| 13 | 541.99 | 2388.14 | 13.22 | 3.27 |
| 14 | 442.05 | 1946.08 | 8.79 | 2.67 |
| 15 | 360.62 | 1585.46 | 5.85 | 2.17 |
| 16 | 294.27 | 1291.19 | 3.90 | 1.77 |
| 17 | 240.24 | 1050.95 | 2.60 | 1.44 |
| 18 | 196.26 | 854.68 | 1.73 | 1.17 |
| 19 | 160.50 | 694.18 | 1.16 | 0.95 |
| 20 | 131.45 | 562.73 | 0.78 | 0.77 |
| 21 | 107.90 | 454.83 | 0.52 | 0.62 |
| 22 | 88.87 | 365.96 | 0.36 | 0.50 |
| 23 | 73.56 | 292.40 | 0.24 | 0.40 |
| 24 | 61.32 | 231.08 | 0.17 | 0.32 |
| 25 | 51.65 | 179.43 | 0.12 | 0.25 |
| 26 | 44.14 | 135.28 | 0.09 | 0.19 |
| 27 | 38.48 | 96.80 | 0.07 | 0.13 |
| 28 | 34.43 | 62.37 | 0.05 | 0.09 |
| 29 | 31.82 | 30.54 | 0.05 | 0.04 |
| 30 | 30.54 | 0.00 | 0.04 | 0.00 |

- totals: disruption 5291.69 + accrual 204.55 = schedule cost 5496.24 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 52000.00 (A), deadline 53396.99 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- none: every mapped defense's control is already in force at the tenant

### cost breakdown (cents-exact)

- mitigation disruption: 5291.69
- exposure accrual (while executing): 204.55
- surface schedule cost: 5496.24 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 1192.45

## Surface: dr-mcp-lane (service, criticality 4) — asset 620000.00 EUR, cutover 48000.00

### severity (CVSS v3.1 + v4.0)

- no correlated CVE lands on this surface (no CWE overlap) — recorded, never invented
- distribution: 0 CVE(s) — mean -0.00 (NONE) median 0.00 max 0.00

### loss curve (quarter, EUR) — ALE ≤ asset gate: PASS

- mean quarterly 26900.89 (SE ±58.58) — ALE annualized 107603.57 — asset 620000.00
- percentiles: P50 22399.26 | P90 39728.89 | P95 49958.30 | P99 80675.31
- exceedance (loss ≥ x): ≥23000: 0.4627, ≥46000: 0.0642, ≥115000: 0.0026, ≥230000: 0.0001
- lognormal fit (method of moments): μln 10.095152 σln 0.457740 (reporting lens — the simulated percentiles stay the curve)
- provenance: FAIR-U loss model (mitred-quantify convention), quarter horizon (mitred.econ/v1) — calibration placeholder — tenant-owned distributions; provenance on every number

### BSM delay option (pricing analogy — declared assumptions)

- S 26900.89 (quarterly expected exposure) | K 48000.00 (cutover) | T 0.0821 y | premium 46.02 (Δ 0.0194, vega 363.6891)
- Black-76 premium 46.02 — implied vol 0.9155 (input 0.9155)
- second opinion (matchgorithm GBDT over telemetry exposure): unavailable (no telemetry to price against the MC ALE 26900.89 here) — [UNAVAILABLE], the opinion declines rather than pricing an invented floor
- second opinion n/a — the GBDT telemetry assigns no positive loss here; the opinion declines honestly rather than pricing an invented floor
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.2128)

- urgency multiplier u = 1.25 (derived): derived from the k-means risk tier (tier 1 of 3, rank 1 by mean telemetry exposure) — bounded scaling [0.5, 2]
- matchgorithm tier: cluster 1 (of 3) — rank 1 by mean telemetry exposure
| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 5155.51 | 21745.38 | 1763.00 | 23.83 |
| 2 | 4167.48 | 17577.90 | 1152.01 | 19.26 |
| 3 | 3368.81 | 14209.09 | 752.77 | 15.57 |
| 4 | 2723.20 | 11485.90 | 491.89 | 12.59 |
| 5 | 2201.32 | 9284.58 | 321.42 | 10.17 |
| 6 | 1779.46 | 7505.12 | 210.03 | 8.22 |
| 7 | 1438.45 | 6066.67 | 137.25 | 6.65 |
| 8 | 1162.81 | 4903.86 | 89.69 | 5.37 |
| 9 | 939.99 | 3963.87 | 58.61 | 4.34 |
| 10 | 759.89 | 3203.98 | 38.30 | 3.51 |
| 11 | 614.31 | 2589.67 | 25.03 | 2.84 |
| 12 | 496.65 | 2093.02 | 16.36 | 2.29 |
| 13 | 401.55 | 1691.48 | 10.69 | 1.85 |
| 14 | 324.69 | 1366.79 | 6.99 | 1.50 |
| 15 | 262.59 | 1104.20 | 4.57 | 1.21 |
| 16 | 212.42 | 891.78 | 2.99 | 0.98 |
| 17 | 171.90 | 719.88 | 1.96 | 0.79 |
| 18 | 139.19 | 580.69 | 1.29 | 0.64 |
| 19 | 112.81 | 467.89 | 0.84 | 0.51 |
| 20 | 91.55 | 376.34 | 0.56 | 0.41 |
| 21 | 74.45 | 301.89 | 0.37 | 0.33 |
| 22 | 60.73 | 241.16 | 0.24 | 0.26 |
| 23 | 49.77 | 191.39 | 0.16 | 0.21 |
| 24 | 41.08 | 150.31 | 0.11 | 0.16 |
| 25 | 34.25 | 116.07 | 0.08 | 0.13 |
| 26 | 28.97 | 87.09 | 0.06 | 0.10 |
| 27 | 25.02 | 62.08 | 0.04 | 0.07 |
| 28 | 22.20 | 39.88 | 0.03 | 0.04 |
| 29 | 20.38 | 19.50 | 0.03 | 0.02 |
| 30 | 19.50 | 0.00 | 0.03 | 0.00 |

- totals: disruption 5087.39 + accrual 123.88 = schedule cost 5211.27 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 48000.00 (A), deadline 48884.41 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- none: every mapped defense's control is already in force at the tenant

### cost breakdown (cents-exact)

- mitigation disruption: 5087.39
- exposure accrual (while executing): 123.88
- surface schedule cost: 5211.27 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 760.54

## Surface: dr-platform-core (asset, criticality 5) — asset 1750000.00 EUR, cutover 135000.00

### severity (CVSS v3.1 + v4.0)

- no correlated CVE lands on this surface (no CWE overlap) — recorded, never invented
- distribution: 0 CVE(s) — mean -0.00 (NONE) median 0.00 max 0.00

### loss curve (quarter, EUR) — ALE ≤ asset gate: PASS

- mean quarterly 188354.83 (SE ±323.97) — ALE annualized 753419.32 — asset 1750000.00
- percentiles: P50 163350.17 | P90 263561.54 | P95 319796.09 | P99 481432.65
- exceedance (loss ≥ x): ≥57500: 1.0000, ≥115000: 0.9915, ≥287500: 0.0731, ≥575000: 0.0047
- lognormal fit (method of moments): μln 12.078201 σln 0.368461 (reporting lens — the simulated percentiles stay the curve)
- provenance: FAIR-U loss model (mitred-quantify convention), quarter horizon (mitred.econ/v1) — calibration placeholder — tenant-owned distributions; provenance on every number

### BSM delay option (pricing analogy — declared assumptions)

- S 188354.83 (quarterly expected exposure) | K 135000.00 (cutover) | T 0.0821 y | premium 54486.72 (Δ 0.9549, vega 5126.7074)
- Black-76 premium 54486.72 — implied vol 0.7369 (input 0.7369)
- second opinion (matchgorithm GBDT over telemetry exposure): unavailable (no telemetry to price against the MC ALE 188354.83 here) — [UNAVAILABLE], the opinion declines rather than pricing an invented floor
- second opinion n/a — the GBDT telemetry assigns no positive loss here; the opinion declines honestly rather than pricing an invented floor
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 3.3708)

- urgency multiplier u = 2.00 (derived): derived from the k-means risk tier (tier 0 of 3, rank 0 by mean telemetry exposure) — bounded scaling [0.5, 2]
- matchgorithm tier: cluster 0 (of 3) — rank 0 by mean telemetry exposure
| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 181882.32 | 6472.51 | 125881.30 | 21.28 |
| 2 | 6250.09 | 222.42 | 148.65 | 0.73 |
| 3 | 214.77 | 7.64 | 0.18 | 0.03 |
| 4 | 7.38 | 0.26 | 0.00 | 0.00 |
| 5 | 0.25 | 0.01 | 0.00 | 0.00 |
| 6 | 0.01 | 0.00 | 0.00 | 0.00 |
| 7 | 0.00 | 0.00 | 0.00 | 0.00 |
| 8 | 0.00 | 0.00 | 0.00 | 0.00 |
| 9 | 0.00 | 0.00 | 0.00 | 0.00 |
| 10 | 0.00 | 0.00 | 0.00 | 0.00 |
| 11 | 0.00 | 0.00 | 0.00 | 0.00 |
| 12 | 0.00 | 0.00 | 0.00 | 0.00 |
| 13 | 0.00 | 0.00 | 0.00 | 0.00 |
| 14 | 0.00 | 0.00 | 0.00 | 0.00 |
| 15 | 0.00 | 0.00 | 0.00 | 0.00 |
| 16 | 0.00 | 0.00 | 0.00 | 0.00 |
| 17 | 0.00 | 0.00 | 0.00 | 0.00 |
| 18 | 0.00 | 0.00 | 0.00 | 0.00 |
| 19 | 0.00 | 0.00 | 0.00 | 0.00 |
| 20 | 0.00 | 0.00 | 0.00 | 0.00 |
| 21 | 0.00 | 0.00 | 0.00 | 0.00 |
| 22 | 0.00 | 0.00 | 0.00 | 0.00 |
| 23 | 0.00 | 0.00 | 0.00 | 0.00 |
| 24 | 0.00 | 0.00 | 0.00 | 0.00 |
| 25 | 0.00 | 0.00 | 0.00 | 0.00 |
| 26 | 0.00 | 0.00 | 0.00 | 0.00 |
| 27 | 0.00 | 0.00 | 0.00 | 0.00 |
| 28 | 0.00 | 0.00 | 0.00 | 0.00 |
| 29 | 0.00 | 0.00 | 0.00 | 0.00 |
| 30 | 0.00 | 0.00 | 0.00 | 0.00 |

- totals: disruption 126030.12 + accrual 22.04 = schedule cost 126052.15 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 135000.00 (A), deadline 153577.46 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- none: every mapped defense's control is already in force at the tenant

### cost breakdown (cents-exact)

- mitigation disruption: 126030.12
- exposure accrual (while executing): 22.04
- surface schedule cost: 126052.16 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 18555.43

## Surface: econ-data-loader (service, criticality 3) — asset 440000.00 EUR, cutover 30000.00

### severity (CVSS v3.1 + v4.0)

- CVE-2026-7001 (CWE-22) → CAPEC CAPEC-126 : base 7.5 HIGH (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N; no v4.0 row), source nvd@nist.gov, published 2026-02-03T10:14:00.000
- distribution: 1 CVE(s) — mean 7.50 (HIGH) median 7.50 max 7.50

### loss curve (quarter, EUR) — ALE ≤ asset gate: PASS

- mean quarterly 15364.37 (SE ±23.17) — ALE annualized 61457.50 — asset 440000.00
- percentiles: P50 13574.63 | P90 20869.36 | P95 24843.38 | P99 36172.12
- exceedance (loss ≥ x): ≥16500: 0.2394, ≥33000: 0.0153, ≥82500: 0.0001, ≥165000: 0.0000
- lognormal fit (method of moments): μln 9.586810 σln 0.325565 (reporting lens — the simulated percentiles stay the curve)
- provenance: FAIR-U loss model (mitred-quantify convention), quarter horizon (mitred.econ/v1) — calibration placeholder — tenant-owned distributions; provenance on every number

### BSM delay option (pricing analogy — declared assumptions)

- S 15364.37 (quarterly expected exposure) | K 30000.00 (cutover) | T 0.0821 y | premium 0.17 (Δ 0.0003, vega 4.1305)
- Black-76 premium 0.17 — implied vol 0.6511 (input 0.6511)
- second opinion (matchgorithm GBDT over telemetry exposure): unavailable (no telemetry to price against the MC ALE 15364.37 here) — [UNAVAILABLE], the opinion declines rather than pricing an invented floor
- second opinion n/a — the GBDT telemetry assigns no positive loss here; the opinion declines honestly rather than pricing an invented floor
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.1701)

- urgency multiplier u = 2.00 (derived): derived from the k-means risk tier (tier 0 of 3, rank 0 by mean telemetry exposure) — bounded scaling [0.5, 2]
- matchgorithm tier: cluster 0 (of 3) — rank 0 by mean telemetry exposure
| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 2403.76 | 12960.61 | 734.30 | 12.43 |
| 2 | 2027.76 | 10932.85 | 522.55 | 10.48 |
| 3 | 1710.58 | 9222.27 | 371.86 | 8.84 |
| 4 | 1443.03 | 7779.24 | 264.63 | 7.46 |
| 5 | 1217.35 | 6561.89 | 188.33 | 6.29 |
| 6 | 1026.98 | 5534.91 | 134.03 | 5.31 |
| 7 | 866.41 | 4668.50 | 95.40 | 4.48 |
| 8 | 730.97 | 3937.53 | 67.90 | 3.78 |
| 9 | 616.73 | 3320.80 | 48.34 | 3.18 |
| 10 | 520.39 | 2800.40 | 34.42 | 2.69 |
| 11 | 439.15 | 2361.25 | 24.51 | 2.26 |
| 12 | 370.65 | 1990.60 | 17.46 | 1.91 |
| 13 | 312.90 | 1677.71 | 12.44 | 1.61 |
| 14 | 264.23 | 1413.48 | 8.87 | 1.36 |
| 15 | 223.22 | 1190.26 | 6.33 | 1.14 |
| 16 | 188.69 | 1001.57 | 4.52 | 0.96 |
| 17 | 159.63 | 841.94 | 3.24 | 0.81 |
| 18 | 135.21 | 706.73 | 2.32 | 0.68 |
| 19 | 114.70 | 592.03 | 1.67 | 0.57 |
| 20 | 97.53 | 494.50 | 1.21 | 0.47 |
| 21 | 83.18 | 411.32 | 0.88 | 0.39 |
| 22 | 71.25 | 340.07 | 0.65 | 0.33 |
| 23 | 61.38 | 278.69 | 0.48 | 0.27 |
| 24 | 53.30 | 225.39 | 0.36 | 0.22 |
| 25 | 46.76 | 178.64 | 0.28 | 0.17 |
| 26 | 41.58 | 137.06 | 0.22 | 0.13 |
| 27 | 37.60 | 99.46 | 0.18 | 0.10 |
| 28 | 34.71 | 64.75 | 0.15 | 0.06 |
| 29 | 32.84 | 31.91 | 0.14 | 0.03 |
| 30 | 31.91 | 0.00 | 0.13 | 0.00 |

- totals: disruption 2547.80 + accrual 78.40 = schedule cost 2626.20 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 30000.00 (A), deadline 30441.99 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- none: every mapped defense's control is already in force at the tenant

### cost breakdown (cents-exact)

- mitigation disruption: 2547.80
- exposure accrual (while executing): 78.40
- surface schedule cost: 2626.20 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 363.59

## Surface: evidence-serve-seam (service, criticality 2) — asset 110000.00 EUR, cutover 14000.00

### severity (CVSS v3.1 + v4.0)

- no correlated CVE lands on this surface (no CWE overlap) — recorded, never invented
- distribution: 0 CVE(s) — mean -0.00 (NONE) median 0.00 max 0.00

### loss curve (quarter, EUR) — ALE ≤ asset gate: PASS

- mean quarterly 4048.26 (SE ±5.32) — ALE annualized 16193.02 — asset 110000.00
- percentiles: P50 3636.03 | P90 5343.57 | P95 6256.76 | P99 8843.75
- exceedance (loss ≥ x): ≥3900: 0.3675, ≥7800: 0.0187, ≥19500: 0.0001, ≥39000: 0.0000
- lognormal fit (method of moments): μln 8.265239 σln 0.285667 (reporting lens — the simulated percentiles stay the curve)
- provenance: FAIR-U loss model (mitred-quantify convention), quarter horizon (mitred.econ/v1) — calibration placeholder — tenant-owned distributions; provenance on every number

### BSM delay option (pricing analogy — declared assumptions)

- S 4048.26 (quarterly expected exposure) | K 14000.00 (cutover) | T 0.0821 y | premium 0.00 (Δ 0.0000, vega 0.0000)
- Black-76 premium 0.00 — implied vol n/a (premium below the zero-vol floor — honest None) (input 0.5713)
- second opinion (matchgorithm GBDT over telemetry exposure): unavailable (no telemetry to price against the MC ALE 4048.26 here) — [UNAVAILABLE], the opinion declines rather than pricing an invented floor
- second opinion n/a — the GBDT telemetry assigns no positive loss here; the opinion declines honestly rather than pricing an invented floor
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.0375)

- urgency multiplier u = 0.50 (derived): derived from the k-means risk tier (tier 2 of 3, rank 2 by mean telemetry exposure) — bounded scaling [0.5, 2]
- matchgorithm tier: cluster 2 (of 3) — rank 2 by mean telemetry exposure
| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 184.77 | 3863.49 | 29.16 | 4.23 |
| 2 | 179.33 | 3684.16 | 27.47 | 4.04 |
| 3 | 174.15 | 3510.00 | 25.91 | 3.85 |
| 4 | 169.22 | 3340.79 | 24.46 | 3.66 |
| 5 | 164.52 | 3176.26 | 23.12 | 3.48 |
| 6 | 160.06 | 3016.21 | 21.88 | 3.31 |
| 7 | 155.81 | 2860.40 | 20.74 | 3.13 |
| 8 | 151.79 | 2708.60 | 19.68 | 2.97 |
| 9 | 147.98 | 2560.62 | 18.71 | 2.81 |
| 10 | 144.38 | 2416.23 | 17.81 | 2.65 |
| 11 | 140.99 | 2275.25 | 16.98 | 2.49 |
| 12 | 137.79 | 2137.46 | 16.22 | 2.34 |
| 13 | 134.78 | 2002.68 | 15.52 | 2.19 |
| 14 | 131.97 | 1870.71 | 14.88 | 2.05 |
| 15 | 129.34 | 1741.38 | 14.29 | 1.91 |
| 16 | 126.89 | 1614.49 | 13.75 | 1.77 |
| 17 | 124.62 | 1489.87 | 13.27 | 1.63 |
| 18 | 122.52 | 1367.35 | 12.82 | 1.50 |
| 19 | 120.60 | 1246.75 | 12.42 | 1.37 |
| 20 | 118.85 | 1127.90 | 12.07 | 1.24 |
| 21 | 117.26 | 1010.64 | 11.75 | 1.11 |
| 22 | 115.84 | 894.80 | 11.46 | 0.98 |
| 23 | 114.58 | 780.22 | 11.22 | 0.86 |
| 24 | 113.49 | 666.73 | 11.00 | 0.73 |
| 25 | 112.55 | 554.18 | 10.82 | 0.61 |
| 26 | 111.77 | 442.41 | 10.67 | 0.48 |
| 27 | 111.15 | 331.27 | 10.55 | 0.36 |
| 28 | 110.68 | 220.59 | 10.46 | 0.24 |
| 29 | 110.37 | 110.22 | 10.41 | 0.12 |
| 30 | 110.22 | 0.00 | 10.38 | 0.00 |

- totals: disruption 479.90 + accrual 58.11 = schedule cost 538.00 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 14000.00 (A), deadline 14133.09 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- none: every mapped defense's control is already in force at the tenant

### cost breakdown (cents-exact)

- mitigation disruption: 479.90
- exposure accrual (while executing): 58.11
- surface schedule cost: 538.01 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 74.99

## Surface: thesix-crypto-face (asset, criticality 4) — asset 640000.00 EUR, cutover 46000.00

### severity (CVSS v3.1 + v4.0)

- no correlated CVE lands on this surface (no CWE overlap) — recorded, never invented
- distribution: 0 CVE(s) — mean -0.00 (NONE) median 0.00 max 0.00

### loss curve (quarter, EUR) — ALE ≤ asset gate: PASS

- mean quarterly 19792.48 (SE ±33.26) — ALE annualized 79169.91 — asset 640000.00
- percentiles: P50 17239.06 | P90 27481.67 | P95 33309.38 | P99 49806.52
- exceedance (loss ≥ x): ≥23500: 0.1713, ≥47000: 0.0129, ≥117500: 0.0001, ≥235000: 0.0000
- lognormal fit (method of moments): μln 9.828054 σln 0.360565 (reporting lens — the simulated percentiles stay the curve)
- provenance: FAIR-U loss model (mitred-quantify convention), quarter horizon (mitred.econ/v1) — calibration placeholder — tenant-owned distributions; provenance on every number

### BSM delay option (pricing analogy — declared assumptions)

- S 19792.48 (quarterly expected exposure) | K 46000.00 (cutover) | T 0.0821 y | premium 0.03 (Δ 0.0000, vega 0.8715)
- Black-76 premium 0.03 — implied vol 0.7211 (input 0.7211)
- second opinion (matchgorithm GBDT over telemetry exposure): unavailable (no telemetry to price against the MC ALE 19792.48 here) — [UNAVAILABLE], the opinion declines rather than pricing an invented floor
- second opinion n/a — the GBDT telemetry assigns no positive loss here; the opinion declines honestly rather than pricing an invented floor
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.1199)

- urgency multiplier u = 1.25 (derived): derived from the k-means risk tier (tier 1 of 3, rank 1 by mean telemetry exposure) — bounded scaling [0.5, 2]
- matchgorithm tier: cluster 1 (of 3) — rank 1 by mean telemetry exposure
| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 2240.43 | 17552.05 | 589.41 | 14.43 |
| 2 | 1987.68 | 15564.37 | 463.93 | 12.79 |
| 3 | 1763.55 | 13800.82 | 365.20 | 11.34 |
| 4 | 1564.82 | 12235.99 | 287.53 | 10.06 |
| 5 | 1388.63 | 10847.37 | 226.43 | 8.92 |
| 6 | 1232.42 | 9614.94 | 178.35 | 7.90 |
| 7 | 1093.97 | 8520.97 | 140.53 | 7.00 |
| 8 | 971.27 | 7549.70 | 110.77 | 6.21 |
| 9 | 862.55 | 6687.15 | 87.36 | 5.50 |
| 10 | 766.26 | 5920.89 | 68.95 | 4.87 |
| 11 | 681.00 | 5239.89 | 54.46 | 4.31 |
| 12 | 605.55 | 4634.35 | 43.06 | 3.81 |
| 13 | 538.81 | 4095.53 | 34.09 | 3.37 |
| 14 | 479.84 | 3615.70 | 27.04 | 2.97 |
| 15 | 427.77 | 3187.93 | 21.49 | 2.62 |
| 16 | 381.86 | 2806.06 | 17.12 | 2.31 |
| 17 | 341.46 | 2464.61 | 13.69 | 2.03 |
| 18 | 305.97 | 2158.64 | 10.99 | 1.77 |
| 19 | 274.88 | 1883.76 | 8.87 | 1.55 |
| 20 | 247.76 | 1636.00 | 7.21 | 1.34 |
| 21 | 224.20 | 1411.80 | 5.90 | 1.16 |
| 22 | 203.87 | 1207.93 | 4.88 | 0.99 |
| 23 | 186.48 | 1021.45 | 4.08 | 0.84 |
| 24 | 171.77 | 849.69 | 3.46 | 0.70 |
| 25 | 159.53 | 690.16 | 2.99 | 0.57 |
| 26 | 149.59 | 540.56 | 2.63 | 0.44 |
| 27 | 141.81 | 398.76 | 2.36 | 0.33 |
| 28 | 136.07 | 262.69 | 2.17 | 0.22 |
| 29 | 132.28 | 130.41 | 2.05 | 0.11 |
| 30 | 130.41 | 0.00 | 2.00 | 0.00 |

- totals: disruption 2789.02 + accrual 120.44 = schedule cost 2909.45 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 46000.00 (A), deadline 46488.03 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- none: every mapped defense's control is already in force at the tenant

### cost breakdown (cents-exact)

- mitigation disruption: 2789.02
- exposure accrual (while executing): 120.44
- surface schedule cost: 2909.46 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 367.60

## Deadline calendar (regulation registry — the deadline authority)

- NIS2 | Art.23(3) early warning | early-warning | 24 h (1 d) | EMEA | NIS2 Directive (EU) 2022/2555 Art. 23: 24-hour early warning, verified in economics.md Phase 2; early warning indicates suspected cause and containment measures (Art. 23(4)).
- NIS2 | Art.23(3) incident notification | notification | 72 h (3 d) | EMEA | NIS2 Art. 23: 72-hour incident notification, verified in economics.md Phase 2.
- NIS2 | Art.23(3) final report | final-report | 720 h (30 d) | EMEA | NIS2 Art. 23: final report within one month, verified in economics.md Phase 2.
- CER | Art.15(5) incident notification | notification | 24 h (1 d) | EMEA | CER Directive (EU) 2022/2557: entities notify their competent authority without undue delay; the 24-hour figure follows the NIS2-aligned transposition practice recorded in living.toml — VERIFY against the national designation law of record before operational use.
- GDPR | Art.33(1) breach notification | breach-notification | 72 h (3 d) | EMEA | GDPR (EU) 2016/679 Art. 33: notification within 72 hours of becoming aware, standard text; economics.md lists GDPR breach notification in scope.

## Totals (cost decomposition, cents-exact)

- mitigation disruption total: 154872.80
- exposure accrual total: 1200.78
- schedule cost total: 156073.58 (== disruption + accrual, exact in cents)
- expected-loss reduction total: 23231.39

## Honest limits

- BSM is a pricing analogy with declared assumptions (lognormal loss process, quarter horizon, disclosed risk-free proxy) — a decision lens, never a hedge instrument; cyber loss is fat-tailed, ALE stays the baseline.
- Almgren-Chriss schedules are a decision aid on contracted assumptions: linear impact, no jumps; the schedule is *supported* only where it beats both preregistered baselines — otherwise the run reports `inconclusive` (PR #9 falsifiability discipline, adopted).
- The Monte Carlo proves the computation, not the economics: tenant loss inputs are calibration placeholders; provenance sits on every number.
- Deadline data is engineering data for scheduling gates, sourced in the regulation registry — NOT legal advice.

---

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

