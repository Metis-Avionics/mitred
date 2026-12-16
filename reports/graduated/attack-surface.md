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
