package agent

import (
	actool "github.com/Autumn-27/norma/tool"
)

// SpecialistTools returns the tailored, domain-specific toolset for a designated specialist role.
// This prevents prompt token bloat and avoids confusing the model with irrelevant capabilities.
func (t *ToolSet) SpecialistTools(role SpecialistRole) []actool.CoreTool {
	if t != nil {
		t.toolCacheMu.RLock()
		cached := t.cachedRoleTools[role]
		t.toolCacheMu.RUnlock()
		if len(cached) > 0 {
			out := make([]actool.CoreTool, len(cached))
			copy(out, cached)
			return out
		}
	}

	tools := t.specialistToolsCore(role)
	hasClearance := false
	for _, tl := range tools {
		if tl != nil && tl.Name() == "request_human_browser_clearance" {
			hasClearance = true
			break
		}
	}
	if !hasClearance {
		tools = append(tools, t.requestHumanBrowserClearance())
	}

	if t != nil {
		stored := make([]actool.CoreTool, len(tools))
		copy(stored, tools)
		t.toolCacheMu.Lock()
		if t.cachedRoleTools == nil {
			t.cachedRoleTools = make(map[SpecialistRole][]actool.CoreTool, 10)
		}
		t.cachedRoleTools[role] = stored
		t.toolCacheMu.Unlock()
	}
	return tools
}

func (t *ToolSet) cachedDomainToolByName() map[string]actool.CoreTool {
	if t != nil {
		t.toolCacheMu.RLock()
		cached := t.cachedDomainByName
		t.toolCacheMu.RUnlock()
		if len(cached) > 0 {
			return cached
		}
	}
	all := t.AllDomainTools()
	byName := make(map[string]actool.CoreTool, len(all))
	for _, dt := range all {
		if dt != nil {
			byName[dt.Name()] = dt
		}
	}
	if t != nil {
		t.toolCacheMu.Lock()
		if len(t.cachedDomainByName) == 0 {
			t.cachedDomainByName = byName
		} else {
			byName = t.cachedDomainByName
		}
		t.toolCacheMu.Unlock()
	}
	return byName
}

func (t *ToolSet) specialistToolsCore(role SpecialistRole) []actool.CoreTool {
	switch role {
	case RoleRecon:
		return []actool.CoreTool{
			t.listFindings(),
			t.addFinding(),
			t.auditFinding(),
			t.triageFinding(),
			t.lookupPlatformTaxonomy(),
			t.validateFinding(),
			t.recordFact(),
			t.recordPrimitive(),
			t.resolveChains(),
			t.insertAssets(),
			t.listAssets(),
			t.tlsInspect(),
			t.dnsEnum(),
			t.vhostProbe(),
			t.serviceFingerprint(),
			t.cliIngestScanOutput(),
			t.webCrawlSPA(),
			t.webRscan(),
			t.webBurpStatus(),
			t.webBurpSyncScope(),
			t.webBurpProxyHistory(),
			t.webBurpWebsocketHistory(),
			t.webBurpActiveScan(),
			t.webBurpScanStatus(),
			t.webBurpGenerateCollaborator(),
			t.webBurpPollCollaborator(),
			t.webBurpGetIssues(),
			t.webBurpDecodeEncode(),
			t.webBurpSendRepeater(),
			t.webBurpSendIntruder(),
			t.webBurpIntruderRun(),
			t.webBurpOrganizer(),
			t.webBurpProxyIntercept(),
			t.webBurpCompare(),
			t.webBurpAnalyzeTokens(),
			t.webBurpListBChecks(),
			t.webBurpVerifyIssue(),
			t.webBurpExtractPrincipals(),
			t.webBurpAuditJWT(),
			t.webBurpAuditGraphQLWS(),
			t.webAuditJWT(),
			t.webAuditProtocol(),
			t.webBurpCoverageSync(),
			t.webBurpGetSitemap(),
			t.webBurpSendWebSocket(),
			t.webBurpManageBCheck(),
			t.webBurpMCPRaw(),
			t.webBurpTaskControl(),
			t.webBurpProjectOptions(),
			t.businessInvariantFuzz(),
			t.webTestAuthMatrix(),
			t.webTestRaceCondition(),
			t.webAuditEndpointAccess(),
			t.webCrawlStateGraph(),
			t.apiReconHarvestStatic(),
			t.apiReconSpiderMPA(),
			t.apiReconRoutePermTree(),
			t.webPivotCloudSSRF(),
			t.bountyValidateTarget(),
			t.bountyGetAuditLog(),
			t.reportGenerateBountySubmission(),
			t.httpRequest(),
			t.sessionLogin(),
			t.httpProbe(),
			t.saveScript(),
			t.runScript(),
			t.readOutput(),
			t.diffResponses(),
			t.apiContract(),
			t.apiIngestSurface(), t.apiSynthesizeViableHarness(),
			t.apiFuzzStartDaemon(), t.apiFuzzStatusDaemon(), t.apiFuzzInjectSeed(),
			t.apiFuzzStopDaemon(), t.apiFuzzListSessions(), t.apiFuzzDedupAnomalies(), t.apiFuzzTriageAnomaly(),
			t.pocScaffold(), t.fuzzParam(),
			t.jobStart(),
			t.jobStatus(),
			t.jobOutput(),
			t.jobStop(),
			t.hostTools(),
			t.blackboardGetState(),
			t.blackboardBreakPlateau(),
			t.blackboardPromoteChain(),
			t.blackboardBridgeChains(),
			t.cloudAuditSurface(),
			t.k8sSurfaceAudit(),
			t.mobileAPKAudit(),
			t.mobileFridaHook(),
			t.mobileDeviceManage(),
			t.mobileDynamicCrawlAndFuzz(),
			t.cliRunAdapted(),
			t.infraMiddlewareAudit(),
			t.llmAppAudit(),
			t.smartContractAudit(),
			t.paymentSecurityAudit(),
			t.searchAllWorkerTraces(),
			t.getWorkerTrace(),
			t.nodeDetail(),
			t.oastToken(), t.oastPoll(),
			t.searchVulns(), t.getVuln(), t.searchRecentCritical(), t.scanWithNuclei(), t.netContext(), t.viewImage(), t.authRequest(),
			t.kbSearch(), t.kbGet(), t.kbMarkUsed(), t.kbRecord(), t.searchExperience(),
			t.payloadCorpusSearch(), t.payloadCorpusGet(), t.payloadCorpusWordlists(),
			t.bypassProbeOracle(), t.payloadCraftAdaptive(), t.payloadTransformPipeline(), t.bypassRecordWinning(),
			t.jsAudit(), t.miniappUnpack(), t.miniappAudit(), t.saveEvidence(), t.listArtifacts(), t.evidenceCheck(),
			t.hexstrikeStatus(), t.hexstrikeWebSurface(), t.hexstrikeSubdomainOSINT(), t.hexstrikePipelineTransform(), t.hexstrikeActiveWeb(), t.hexstrikeNetworkFastScan(), t.hexstrikeNetworkADAudit(), t.hexstrikeCloudIaCTrivy(), t.hexstrikeRemoteBridge(),
			t.patchWatchManage(), t.patchSemanticDiff(), t.patchDraftExploits(), t.targetVersionRecon(), t.patchResolveUpstreamDiff(), t.patchExecuteLoop(), t.forgeVerifyChainPoV(),
		}

	case RoleStaticResearch:
		return []actool.CoreTool{
			t.listFindings(),
			t.addFinding(),
			t.auditFinding(),
			t.triageFinding(),
			t.lookupPlatformTaxonomy(),
			t.recordFact(),
			t.recordPrimitive(),
			t.resolveChains(),
			t.blackboardGetState(),
			t.blackboardBreakPlateau(),
			t.blackboardPromoteChain(),
			t.blackboardBridgeChains(),
			t.mobileAPKAudit(),
			t.mobileDeviceManage(),
			t.forgeConcolicSolvePath(),
			t.sandboxVerifyPoV(),
			t.sandboxVerifyDeterministicPoV(),
			t.forgeVerifyChainPoV(),
			t.sandboxExecuteCommand(),
			t.sandboxListBackends(),
			t.cpgScanTaintPaths(),
			t.cpgBuildWholeProgramGraph(),
			t.cpgFindInterproceduralTaint(),
			t.cpgExtractSemanticSlice(),
			t.cpgGenerateVulnerabilityHypotheses(),
			t.cpgAnalyzeRootCause(),
			t.buildIngestProject(),
			t.buildCompileInstrumented(),
			t.buildExtractAPISignatures(),
			t.buildSynthesizeViableHarness(),
			t.fuzzNormalizeTrace(),
			t.remediationSynthesizePatch(),
			t.remediationVerifyDualCriteria(),
			t.remediationApplyPatch(),
			t.vfsBeginTransaction(),
			t.vfsStagePatch(),
			t.vfsInspectStaged(),
			t.vfsCommitTransaction(),
			t.vfsRollbackTransaction(),
			t.remediationDifferentialFuzz(),
			t.remediationBenchmarkPatch(),
			t.reportGenerateAIxCCPackage(),
			t.patchDiff(),
			t.pocScaffold(),
			t.saveScript(),
			t.runScript(),
			t.insertAssets(),
			t.listAssets(),
			t.hostTools(),
			t.searchAllWorkerTraces(),
			t.getWorkerTrace(),
			t.nodeDetail(),
			t.oastToken(), t.oastPoll(),
			t.smartContractAudit(),
			t.searchVulns(), t.getVuln(), t.getPoc(), t.searchRecentCritical(), t.viewImage(),
			t.kbSearch(), t.kbGet(), t.kbMarkUsed(), t.kbRecord(), t.searchExperience(),
			t.payloadCorpusSearch(), t.payloadCorpusGet(), t.payloadCorpusWordlists(),
			t.payloadCraftAdaptive(), t.payloadTransformPipeline(), t.bypassProbeOracle(), t.bypassRecordWinning(),
			t.apiReconHarvestStatic(), t.postExploitHandoff(),
			t.repoMap(), t.taintSpec(), t.sastScan(), t.codeTrace(), t.patchVariants(),
			t.patchWatchManage(), t.patchSemanticDiff(), t.patchDraftExploits(), t.targetVersionRecon(), t.patchResolveUpstreamDiff(), t.patchExecuteLoop(),
			t.cloudAuditSurface(), t.k8sSurfaceAudit(),
			t.jsAudit(), t.miniappUnpack(), t.miniappAudit(), t.saveEvidence(), t.listArtifacts(), t.evidenceCheck(), t.readOutput(),
			t.hexstrikeStatus(), t.hexstrikeSubdomainOSINT(), t.hexstrikeCloudIaCTrivy(), t.hexstrikeBinaryForensics(),
		}

	case RoleFuzzer:
		return []actool.CoreTool{
			t.listFindings(),
			t.addFinding(),
			t.auditFinding(),
			t.triageFinding(),
			t.lookupPlatformTaxonomy(),
			t.recordFact(),
			t.recordPrimitive(),
			t.resolveChains(),
			t.blackboardGetState(),
			t.blackboardBreakPlateau(),
			t.blackboardPromoteChain(),
			t.blackboardBridgeChains(),
			t.cliRunAdapted(),
			t.businessInvariantFuzz(),
			t.llmAppAudit(),
			t.forgeConcolicSolvePath(),
			t.forgeDissectBinaryCrash(),
			t.cpgExtractSemanticSlice(),
			t.cpgAnalyzeRootCause(),
			t.sandboxVerifyDeterministicPoV(),
			t.sandboxListBackends(),
			t.debuggerTriageBinary(),
			t.oastToken(),
			t.oastPoll(),
			t.sessionLogin(),
			t.httpRequest(),
			t.httpProbe(),
			t.diffResponses(),
			t.apiContract(),
			t.validateFinding(),
			t.tlsInspect(),
			t.dnsEnum(),
			t.vhostProbe(),
			t.serviceFingerprint(),
			t.cliIngestScanOutput(),
			t.buildIngestProject(),
			t.buildCompileInstrumented(),
			t.buildExtractAPISignatures(),
			t.buildSynthesizeHarness(),
			t.buildSynthesizeViableHarness(),
			t.javaBuildProject(),
			t.javaSynthesizeJazzerHarness(),
			t.javaRunFuzzer(),
			t.fuzzExtractDictionary(),
			t.fuzzGenerateGrammarCorpus(),
			t.fuzzSynthesizeGrammarHarness(),
			t.fuzzStartProtocolDaemon(),
			t.fuzzGenerateHarness(),
			t.fuzzCorpusForge(),
			t.fuzzCMPMutate(),
			t.fuzzBuildSanitizerMatrix(),
			t.fuzzDistillCorpus(),
			t.fuzzGetCoverageBitmap(),
			t.fuzzStartDaemon(),
			t.fuzzStatusDaemon(),
			t.fuzzInjectSeed(),
			t.fuzzStopDaemon(),
			t.fuzzListSessions(),
			t.fuzzTriageCrash(),
			t.fuzzNormalizeTrace(),
			t.fuzzDedupCrashes(),
			t.fuzzGetUniqueCrashes(),
			t.remediationDifferentialFuzz(),
			t.sandboxVerifyPoV(),
			t.fuzzParam(),
			t.apiIngestSurface(), t.apiSynthesizeViableHarness(),
			t.apiFuzzStartDaemon(), t.apiFuzzStatusDaemon(), t.apiFuzzInjectSeed(),
			t.apiFuzzStopDaemon(), t.apiFuzzListSessions(), t.apiFuzzDedupAnomalies(), t.apiFuzzTriageAnomaly(),
			t.webRscan(), t.webCrawlSPA(), t.webTestAuthMatrix(), t.webTestRaceCondition(), t.webAuditEndpointAccess(),
			t.webAuditJWT(), t.webAuditProtocol(), t.jsAudit(),
			t.webBurpStatus(), t.webBurpProxyHistory(), t.webBurpSendRepeater(), t.webBurpIntruderRun(),
			t.webBurpVerifyIssue(), t.webBurpGetIssues(), t.webBurpAuditJWT(), t.webBurpAuditGraphQLWS(),
			t.pocScaffold(),
			t.insertAssets(),
			t.listAssets(),
			t.jobStart(),
			t.jobStatus(),
			t.jobOutput(),
			t.jobStop(),
			t.hostTools(),
			t.searchAllWorkerTraces(),
			t.getWorkerTrace(),
			t.nodeDetail(),
			t.kbSearch(), t.kbGet(), t.kbMarkUsed(), t.kbRecord(), t.searchExperience(),
			t.payloadCorpusSearch(), t.payloadCorpusGet(), t.payloadCorpusWordlists(),
			t.bypassProbeOracle(), t.payloadCraftAdaptive(), t.payloadTransformPipeline(), t.bypassRecordWinning(),
			t.saveEvidence(), t.listArtifacts(), t.evidenceCheck(), t.readOutput(), t.saveScript(), t.runScript(),
			t.hexstrikeStatus(), t.hexstrikeBinaryForensics(),
			t.patchSemanticDiff(), t.patchDraftExploits(), t.targetVersionRecon(), t.patchResolveUpstreamDiff(), t.patchExecuteLoop(),
			t.forgeVerifyChainPoV(), t.mobileAPKAudit(), t.mobileDeviceManage(), t.mobileDynamicCrawlAndFuzz(), t.cloudAuditSurface(), t.k8sSurfaceAudit(),
			t.webCrawlStateGraph(), t.webPivotCloudSSRF(), t.paymentSecurityAudit(), t.smartContractAudit(), t.infraMiddlewareAudit(), t.miniappUnpack(), t.miniappAudit(),
		}

	case RoleDebuggerTriage:
		return []actool.CoreTool{
			t.listFindings(),
			t.addFinding(),
			t.auditFinding(),
			t.triageFinding(),
			t.lookupPlatformTaxonomy(),
			t.recordFact(),
			t.recordPrimitive(),
			t.blackboardGetState(),
			t.blackboardPromoteChain(),
			t.blackboardBreakPlateau(),
			t.blackboardBridgeChains(),
			t.resolveChains(),
			t.debuggerTriageBinary(),
			t.forgeDissectBinaryCrash(),
			t.forgeConcolicSolvePath(),
			t.forgeFindGadgets(),
			t.forgeSolveConstraints(),
			t.forgeSynthesizeExploitLayout(),
			t.forgeModelHeapLayout(),
			t.forgeSynthesizePoV(),
			t.forgeVerifyChainPoV(),
			t.fuzzStatusDaemon(),
			t.fuzzInjectSeed(),
			t.fuzzListSessions(),
			t.fuzzTriageCrash(),
			t.fuzzNormalizeTrace(),
			t.fuzzDedupCrashes(),
			t.fuzzGetUniqueCrashes(),
			t.cpgScanTaintPaths(),
			t.cpgExtractSemanticSlice(),
			t.cpgAnalyzeRootCause(),
			t.sandboxVerifyPoV(),
			t.sandboxVerifyDeterministicPoV(),
			t.sandboxExecuteCommand(),
			t.sandboxListBackends(),
			t.patchDiff(),
			t.pocScaffold(),
			t.saveScript(),
			t.runScript(),
			t.jobStart(),
			t.jobStatus(),
			t.jobOutput(),
			t.jobStop(),
			t.hostTools(),
			t.searchAllWorkerTraces(),
			t.getWorkerTrace(),
			t.nodeDetail(),
			t.kbSearch(), t.kbGet(), t.kbMarkUsed(), t.kbRecord(), t.searchExperience(),
			t.payloadCorpusSearch(), t.payloadCorpusGet(), t.payloadCorpusWordlists(),
			t.payloadCraftAdaptive(), t.payloadTransformPipeline(), t.bypassProbeOracle(), t.bypassRecordWinning(),
			t.diffResponses(), t.webAuditProtocol(), t.postExploitHandoff(),
			t.repoMap(), t.codeTrace(), t.saveEvidence(), t.listArtifacts(), t.evidenceCheck(), t.readOutput(),
			t.hexstrikeStatus(), t.hexstrikeBinaryForensics(),
			t.patchSemanticDiff(), t.patchResolveUpstreamDiff(), t.targetVersionRecon(), t.patchExecuteLoop(), t.mobileAPKAudit(), t.mobileFridaHook(), t.mobileDeviceManage(), t.mobileDynamicCrawlAndFuzz(),
		}

	case RoleExploitArchitect:
		return []actool.CoreTool{
			t.listFindings(),
			t.addFinding(),
			t.auditFinding(),
			t.triageFinding(),
			t.lookupPlatformTaxonomy(),
			t.recordFact(),
			t.recordPrimitive(),
			t.resolveChains(),
			t.forgeSynthesizePoV(),
			t.forgeFindGadgets(),
			t.forgeSolveConstraints(),
			t.forgeSynthesizeExploitLayout(),
			t.forgeConcolicSolvePath(),
			t.forgeModelHeapLayout(),
			t.fuzzInjectSeed(),
			t.fuzzStatusDaemon(),
			t.fuzzTriageCrash(),
			t.fuzzGetUniqueCrashes(),
			t.cpgScanTaintPaths(),
			t.cpgExtractSemanticSlice(),
			t.debuggerTriageBinary(),
			t.forgeDissectBinaryCrash(),
			t.webRscan(),
			t.webCrawlSPA(),
			t.tlsInspect(),
			t.dnsEnum(),
			t.vhostProbe(),
			t.serviceFingerprint(),
			t.webBurpStatus(),
			t.webBurpProxyHistory(),
			t.webBurpWebsocketHistory(),
			t.webBurpActiveScan(),
			t.webBurpSyncScope(),
			t.webBurpSendRepeater(),
			t.webBurpSendIntruder(),
			t.webBurpScanStatus(),
			t.webBurpGenerateCollaborator(),
			t.webBurpPollCollaborator(),
			t.webBurpGetIssues(),
			t.webBurpDecodeEncode(),
			t.webBurpIntruderRun(),
			t.webBurpOrganizer(),
			t.webBurpProxyIntercept(),
			t.webBurpCompare(),
			t.webBurpAnalyzeTokens(),
			t.webBurpListBChecks(),
			t.webBurpVerifyIssue(),
			t.webBurpExtractPrincipals(),
			t.webBurpAuditJWT(),
			t.webBurpAuditGraphQLWS(),
			t.webAuditJWT(),
			t.webAuditProtocol(),
			t.webBurpCoverageSync(),
			t.webBurpGetSitemap(),
			t.webBurpSendWebSocket(),
			t.webBurpManageBCheck(),
			t.webBurpTaskControl(),
			t.webBurpProjectOptions(),
			t.webBurpMCPRaw(),
			t.webTestRaceCondition(),
			t.webTestAuthMatrix(),
			t.webAuditEndpointAccess(),
			t.webCrawlStateGraph(),
			t.apiReconHarvestStatic(),
			t.apiReconSpiderMPA(),
			t.apiReconRoutePermTree(),
			t.webPivotCloudSSRF(),
			t.bountyValidateTarget(),
			t.bountyGetAuditLog(),
			t.reportGenerateBountySubmission(),
			t.httpRequest(),
			t.sessionLogin(),
			t.httpProbe(),
			t.cliIngestScanOutput(),
			t.saveScript(),
			t.runScript(),
			t.readOutput(),
			t.diffResponses(),
			t.apiContract(),
			t.apiIngestSurface(), t.apiSynthesizeViableHarness(),
			t.apiFuzzStartDaemon(), t.apiFuzzStatusDaemon(), t.apiFuzzInjectSeed(),
			t.apiFuzzStopDaemon(), t.apiFuzzListSessions(), t.apiFuzzDedupAnomalies(), t.apiFuzzTriageAnomaly(),
			t.hostTools(),
			t.blackboardGetState(),
			t.blackboardPromoteChain(),
			t.blackboardBreakPlateau(),
			t.blackboardBridgeChains(),
			t.cloudAuditSurface(),
			t.k8sSurfaceAudit(),
			t.mobileAPKAudit(),
			t.mobileFridaHook(),
			t.mobileDeviceManage(),
			t.mobileDynamicCrawlAndFuzz(),
			t.cliRunAdapted(),
			t.infraMiddlewareAudit(),
			t.businessInvariantFuzz(),
			t.llmAppAudit(),
			t.smartContractAudit(),
			t.paymentSecurityAudit(),
			t.sandboxVerifyPoV(),
			t.sandboxVerifyDeterministicPoV(),
			t.forgeVerifyChainPoV(),
			t.sandboxExecuteCommand(),
			t.sandboxListBackends(),
			t.fuzzNormalizeTrace(),
			t.fuzzDedupCrashes(),
			t.cpgAnalyzeRootCause(),
			t.remediationSynthesizePatch(),
			t.remediationVerifyDualCriteria(),
			t.remediationApplyPatch(),
			t.remediationDifferentialFuzz(),
			t.remediationBenchmarkPatch(),
			t.vfsBeginTransaction(),
			t.vfsStagePatch(),
			t.vfsInspectStaged(),
			t.vfsCommitTransaction(),
			t.vfsRollbackTransaction(),
			t.reportGenerateSARIF(),
			t.reportGenerateAuditPackage(),
			t.reportCalculateCVSS(),
			t.reportGenerateAIxCCPackage(),
			t.patchDiff(),
			t.pocScaffold(),
			t.fuzzParam(),
			t.insertAssets(),
			t.listAssets(),
			t.repoMap(),
			t.sastScan(),
			t.codeTrace(),
			t.patchVariants(),
			t.jobStart(),
			t.jobStatus(),
			t.jobOutput(),
			t.jobStop(),
			t.searchAllWorkerTraces(),
			t.getWorkerTrace(),
			t.nodeDetail(),
			t.oastToken(), t.oastPoll(),
			t.listenerStart(), t.listenerStop(), t.listenerSessions(),
			t.c2ListenerCreate(), t.c2ListenerStart(), t.c2ListenerStop(), t.c2Payload(),
			t.c2Sessions(), t.c2SessionApprove(), t.c2Task(), t.c2Tasks(), t.c2TaskApprove(), t.c2TaskCancel(), t.c2Events(),
			t.payloadList(), t.payloadGenerate(), t.payloadScan(),
			t.payloadCorpusSearch(), t.payloadCorpusGet(), t.payloadCorpusWordlists(),
			t.bypassProbeOracle(), t.payloadCraftAdaptive(), t.payloadTransformPipeline(), t.bypassRecordWinning(),
			t.searchVulns(), t.getVuln(), t.getPoc(), t.searchRecentCritical(), t.scanWithNuclei(), t.netContext(), t.viewImage(), t.authRequest(), t.validateFinding(),
			t.kbSearch(), t.kbGet(), t.kbMarkUsed(), t.kbRecord(), t.searchExperience(),
			t.jsAudit(), t.miniappUnpack(), t.miniappAudit(), t.saveEvidence(), t.listArtifacts(), t.evidenceCheck(),
			t.hexstrikeStatus(), t.hexstrikeWebSurface(), t.hexstrikeSubdomainOSINT(), t.hexstrikePipelineTransform(), t.hexstrikeActiveWeb(), t.hexstrikeNetworkFastScan(), t.hexstrikeNetworkADAudit(), t.hexstrikeCredAudit(), t.hexstrikeCloudIaCTrivy(), t.hexstrikeBinaryForensics(), t.hexstrikeC2MSF(), t.hexstrikeRemoteBridge(),
			t.patchWatchManage(), t.patchSemanticDiff(), t.patchDraftExploits(), t.targetVersionRecon(), t.patchResolveUpstreamDiff(), t.patchExecuteLoop(), t.postExploitHandoff(),
		}

	case RoleBypassSpecialist:
		return []actool.CoreTool{
			t.listFindings(), t.addFinding(), t.auditFinding(), t.triageFinding(), t.lookupPlatformTaxonomy(), t.validateFinding(),
			t.recordFact(), t.recordPrimitive(), t.resolveChains(), t.insertAssets(), t.listAssets(),
			t.bypassProbeOracle(), t.payloadCraftAdaptive(), t.payloadTransformPipeline(), t.bypassRecordWinning(),
			t.payloadCorpusSearch(), t.payloadCorpusGet(), t.payloadCorpusWordlists(), t.payloadList(), t.payloadGenerate(), t.payloadScan(),
			t.blackboardGetState(), t.blackboardBreakPlateau(), t.blackboardPromoteChain(), t.blackboardBridgeChains(),
			t.webRscan(), t.webCrawlSPA(), t.webCrawlStateGraph(), t.webTestAuthMatrix(), t.webTestRaceCondition(), t.webAuditEndpointAccess(), t.webAuditJWT(), t.webAuditProtocol(), t.webPivotCloudSSRF(),
			t.webBurpStatus(), t.webBurpSyncScope(), t.webBurpProxyHistory(), t.webBurpWebsocketHistory(), t.webBurpSendRepeater(), t.webBurpSendIntruder(), t.webBurpIntruderRun(), t.webBurpDecodeEncode(), t.webBurpCompare(), t.webBurpVerifyIssue(), t.webBurpAuditJWT(), t.webBurpAuditGraphQLWS(), t.webBurpGenerateCollaborator(), t.webBurpPollCollaborator(), t.webBurpSendWebSocket(), t.webBurpMCPRaw(),
			t.httpRequest(), t.sessionLogin(), t.httpProbe(), t.diffResponses(), t.apiContract(), t.authRequest(), t.oastToken(), t.oastPoll(), t.fuzzParam(), t.jsAudit(),
			t.cloudAuditSurface(), t.k8sSurfaceAudit(), t.mobileAPKAudit(), t.mobileFridaHook(), t.mobileDeviceManage(), t.mobileDynamicCrawlAndFuzz(),
			t.bountyValidateTarget(), t.bountyGetAuditLog(), t.forgeVerifyChainPoV(),
			t.sastScan(), t.codeTrace(), t.cpgAnalyzeRootCause(), t.remediationDifferentialFuzz(),
			t.miniappUnpack(), t.miniappAudit(), t.businessInvariantFuzz(), t.llmAppAudit(), t.paymentSecurityAudit(), t.infraMiddlewareAudit(),
			t.listenerStart(), t.listenerStop(), t.listenerSessions(),
			t.c2ListenerCreate(), t.c2ListenerStart(), t.c2ListenerStop(), t.c2Payload(), t.c2Sessions(), t.c2SessionApprove(), t.c2Task(), t.c2Tasks(), t.c2TaskApprove(), t.c2TaskCancel(), t.c2Events(),
			t.saveScript(), t.runScript(), t.readOutput(), t.hostTools(), t.cliRunAdapted(), t.cliIngestScanOutput(),
			t.jobStart(), t.jobStatus(), t.jobOutput(), t.jobStop(),
			t.searchAllWorkerTraces(), t.getWorkerTrace(), t.nodeDetail(), t.kbSearch(), t.kbGet(), t.kbMarkUsed(), t.kbRecord(), t.searchExperience(),
			t.saveEvidence(), t.listArtifacts(), t.evidenceCheck(), t.viewImage(), t.netContext(),
			t.hexstrikeStatus(), t.hexstrikePipelineTransform(), t.hexstrikeWebSurface(), t.hexstrikeActiveWeb(),
			t.targetVersionRecon(), t.patchResolveUpstreamDiff(), t.patchDraftExploits(), t.patchExecuteLoop(), t.postExploitHandoff(),
		}

	case RolePayloadCrafter:
		return []actool.CoreTool{
			t.listFindings(), t.addFinding(), t.auditFinding(), t.triageFinding(), t.lookupPlatformTaxonomy(), t.validateFinding(),
			t.recordFact(), t.recordPrimitive(), t.resolveChains(), t.insertAssets(), t.listAssets(),
			t.bypassProbeOracle(), t.payloadCraftAdaptive(), t.payloadTransformPipeline(), t.bypassRecordWinning(),
			t.payloadCorpusSearch(), t.payloadCorpusGet(), t.payloadCorpusWordlists(), t.payloadList(), t.payloadGenerate(), t.payloadScan(),
			t.blackboardGetState(), t.blackboardBreakPlateau(), t.blackboardPromoteChain(), t.blackboardBridgeChains(),
			t.forgeVerifyChainPoV(), t.forgeSynthesizePoV(), t.forgeFindGadgets(), t.forgeSolveConstraints(), t.forgeSynthesizeExploitLayout(), t.forgeConcolicSolvePath(), t.forgeModelHeapLayout(),
			t.cpgScanTaintPaths(), t.cpgExtractSemanticSlice(), t.cpgAnalyzeRootCause(), t.sastScan(), t.codeTrace(),
			t.pocScaffold(), t.fuzzParam(), t.apiIngestSurface(), t.apiFuzzInjectSeed(), t.apiReconHarvestStatic(),
			t.webRscan(), t.webCrawlSPA(), t.webCrawlStateGraph(), t.webTestAuthMatrix(), t.webTestRaceCondition(), t.webAuditEndpointAccess(), t.webAuditJWT(), t.webAuditProtocol(), t.webPivotCloudSSRF(),
			t.webBurpStatus(), t.webBurpDecodeEncode(), t.webBurpSendRepeater(), t.webBurpIntruderRun(), t.webBurpVerifyIssue(), t.webBurpAuditJWT(), t.webBurpAuditGraphQLWS(), t.webBurpSendWebSocket(), t.webBurpGenerateCollaborator(), t.webBurpPollCollaborator(),
			t.httpRequest(), t.sessionLogin(), t.httpProbe(), t.diffResponses(), t.apiContract(), t.authRequest(), t.oastToken(), t.oastPoll(), t.jsAudit(), t.miniappUnpack(), t.miniappAudit(),
			t.cloudAuditSurface(), t.k8sSurfaceAudit(), t.mobileAPKAudit(), t.mobileFridaHook(), t.mobileDeviceManage(), t.mobileDynamicCrawlAndFuzz(),
			t.businessInvariantFuzz(), t.llmAppAudit(), t.paymentSecurityAudit(), t.smartContractAudit(), t.infraMiddlewareAudit(),
			t.listenerStart(), t.listenerStop(), t.listenerSessions(), t.c2Payload(), t.postExploitHandoff(),
			t.bountyValidateTarget(), t.saveScript(), t.runScript(), t.readOutput(), t.hostTools(), t.cliRunAdapted(),
			t.jobStart(), t.jobStatus(), t.jobOutput(), t.jobStop(),
			t.searchAllWorkerTraces(), t.getWorkerTrace(), t.nodeDetail(), t.kbSearch(), t.kbGet(), t.kbMarkUsed(), t.kbRecord(), t.searchExperience(),
			t.saveEvidence(), t.listArtifacts(), t.evidenceCheck(), t.viewImage(), t.netContext(),
			t.hexstrikeStatus(), t.hexstrikePipelineTransform(),
			t.targetVersionRecon(), t.patchSemanticDiff(), t.patchResolveUpstreamDiff(), t.patchDraftExploits(), t.patchExecuteLoop(),
		}

	case RoleChaining:
		// Build single-source tool slice for worker_chaining mapped cleanly against cached domain registry.
		byName := t.cachedDomainToolByName()
		out := make([]actool.CoreTool, 0, len(specialistChainingToolKeys))
		for _, key := range specialistChainingToolKeys {
			if tl, ok := byName[key]; ok {
				out = append(out, tl)
			}
		}
		return out

	case RoleExtensionAuditor:
		byName := t.cachedDomainToolByName()
		out := make([]actool.CoreTool, 0, len(specialistExtensionToolKeys))
		for _, key := range specialistExtensionToolKeys {
			if tl, ok := byName[key]; ok {
				out = append(out, tl)
			}
		}
		return out

	default: // RoleGeneral or unknown
		return t.WorkerTools()
	}
}
