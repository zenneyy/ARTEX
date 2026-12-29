package db

import (
	"strings"
	"testing"
)

func TestCapabilityTiersFiniteMaxAndUnlimited(t *testing.T) {
	p1 := ResolveCapabilityProfile(5, "off")
	if p1.Tier != TierFast || p1.IsUnlimited || p1.Protection.ProviderGuardEnabled {
		t.Fatalf("unexpected fast tier profile: %+v", p1)
	}
	p20 := ResolveCapabilityProfile(20, "off")
	if p20.Tier != TierMaxCRS || p20.IsUnlimited || !p20.Resolved {
		t.Fatalf("unexpected max_crs profile: %+v", p20)
	}
	if p20.IsKnobUnlimited(p20.MaxBlockedAutoRecover) {
		t.Fatalf("MaxCRS 20 has non-zero defaults; IsKnobUnlimited expected false")
	}
	zeroPagesTest := 0
	p20Ov := ResolveCapabilityProfileFull(20, "off", &CapabilityOverrides{CrawlerMaxPages: &zeroPagesTest}, nil)
	if !p20Ov.IsKnobUnlimited(p20Ov.CrawlerMaxPages) || p20Ov.IsUnlimited {
		t.Fatalf("single-knob 0 override should report IsKnobUnlimited=true without flipping global IsUnlimited: %+v", p20Ov)
	}

	var uninit CapabilityProfile
	if uninit.IsKnobUnlimited(0) {
		t.Fatalf("uninitialized CapabilityProfile{} must return IsKnobUnlimited(0)=false")
	}

	fmax := ResolveCapabilityProfile(CapabilityLevelFiniteMax, "off")
	if fmax.Level != 21 || fmax.Tier != TierFiniteMax || fmax.IsUnlimited {
		t.Fatalf("expected FiniteMax 21 profile, got %+v", fmax)
	}
	if fmax.MaxBlockedAutoRecover != 100 || fmax.IntruderMaxRequests != 100000 || fmax.CrawlerMaxPages != 25000 || fmax.BypassProbeWaves != 8 || fmax.PatchOuterWaves != 12 {
		t.Fatalf("unexpected FiniteMax budgets: %+v", fmax)
	}
	// Offensive-first: Auto guard mode disables pacing/ban throttles when stealth=off.
	if fmax.Protection.ProviderGuardEnabled || fmax.Protection.TargetBanGuardEnabled {
		t.Fatalf("expected auto protection guards disabled when stealth=off on FiniteMax, got %+v", fmax.Protection)
	}
	fmaxBal := ResolveCapabilityProfile(CapabilityLevelFiniteMax, "balanced")
	if !fmaxBal.Protection.ProviderGuardEnabled || !fmaxBal.Protection.TargetBanGuardEnabled {
		t.Fatalf("expected both protection guards auto-enabled when stealth=balanced on FiniteMax, got %+v", fmaxBal.Protection)
	}

	unlim := ResolveCapabilityProfile(CapabilityLevelUnlimited, "balanced")
	if unlim.Level != 22 || unlim.Tier != TierUnlimited || !unlim.IsUnlimited {
		t.Fatalf("expected Unlimited 22 profile, got %+v", unlim)
	}
	zeroKnobs := []int{
		unlim.MaxBlockedAutoRecover, unlim.ChainBridgeAttempts, unlim.FuzzPlateauStages,
		unlim.ValidatorWAFWaves, unlim.ValidatorCSPWaves, unlim.ValidatorDOMCandidates,
		unlim.ValidatorRateRetries, unlim.ValidatorBackoffMaxMs,
		unlim.APIFuzzMaxTotalRetries, unlim.APIFuzzAuthRetries, unlim.APIFuzzWAFRetries,
		unlim.APIFuzzRateRetries, unlim.APIFuzzSchemaRetries,
		unlim.FuzzParamWaves, unlim.FuzzParamWaveSize, unlim.FuzzParamRateRetries,
		unlim.IntruderMaxRequests, unlim.IntruderRateRetries, unlim.EgressRotationsBurst,
		unlim.CrawlerMaxPages, unlim.CrawlerMaxDepth, unlim.CrawlerAuthRetries,
		unlim.VariantFanoutMax, unlim.HarnessCompileRounds, unlim.RemediationRepairIters,
		unlim.BypassProbeWaves, unlim.PayloadCraftMaxLimit, unlim.PATTSearchLimit,
		unlim.PatchOuterWaves, unlim.PatchOracleProbes, unlim.CLIEvasiveRetries,
	}
	for i, v := range zeroKnobs {
		if v != 0 || !unlim.IsKnobUnlimited(v) {
			t.Fatalf("unlimited knob #%d expected 0 & IsKnobUnlimited=true, got %d", i, v)
		}
	}
	if unlim.StealthMaxConcurrent != 3 || unlim.StealthMaxRPS != 2.0 || !unlim.StealthSuppressBrute {
		t.Fatalf("stealth=balanced should still enforce rate pacing in Unlimited mode, got %+v", unlim)
	}
	if !unlim.Protection.ProviderGuardEnabled || !unlim.Protection.TargetBanGuardEnabled || unlim.Protection.ProviderMinIntervalMs != 150 {
		t.Fatalf("expected balanced-stealth Unlimited protection defaults, got %+v", unlim.Protection)
	}
	unlimFast := ResolveCapabilityProfile(CapabilityLevelUnlimited, "off")
	if unlimFast.Protection.ProviderGuardEnabled || unlimFast.Protection.TargetBanGuardEnabled || unlimFast.Protection.ProviderMinIntervalMs != 0 {
		t.Fatalf("expected stealth=off Unlimited auto protection guards disabled, got %+v", unlimFast.Protection)
	}
}

func TestCapabilityOverridesValidationAndMerge(t *testing.T) {
	neg := -1
	badRate := &CapabilityOverrides{ValidatorRateRetries: &neg}
	if _, err := NormalizeCapabilityOverrides(badRate); err == nil || !strings.Contains(err.Error(), "must be 1..") {
		t.Fatalf("expected negative validator_rate_retries=-1 range error, got err=%v", err)
	}
	zero := 0
	if okRate, err := NormalizeCapabilityOverrides(&CapabilityOverrides{ValidatorRateRetries: &zero}); err != nil || okRate == nil || okRate.ValidatorRateRetries == nil || *okRate.ValidatorRateRetries != 0 {
		t.Fatalf("expected validator_rate_retries=0 (unlimited) to be accepted, got %+v err=%v", okRate, err)
	}

	outOfRange := 999
	if _, err := NormalizeCapabilityOverrides(&CapabilityOverrides{BypassProbeWaves: &outOfRange}); err == nil {
		t.Fatalf("expected out-of-range bypass_probe_waves=999 error")
	}

	zeroPages := 0
	waves := 14
	conc := 12
	rps := 15.5
	jitter := 10
	bmin := 500
	bmax := 2500
	noSuppress := false
	base := &CapabilityOverrides{
		CrawlerMaxPages:      &zeroPages,
		BypassProbeWaves:     &waves,
		StealthMaxConcurrent: &conc,
		StealthMaxRPS:        &rps,
	}
	craft := 320
	overlay := &CapabilityOverrides{
		PayloadCraftMaxLimit: &craft,
		StealthJitterPct:     &jitter,
		StealthBackoffMinMs:  &bmin,
		StealthBackoffMaxMs:  &bmax,
		StealthSuppressBrute: &noSuppress,
	}
	merged := MergeCapabilityOverrides(base, overlay)
	if merged == nil || merged.CrawlerMaxPages == nil || *merged.CrawlerMaxPages != 0 || merged.BypassProbeWaves == nil || *merged.BypassProbeWaves != 14 || merged.PayloadCraftMaxLimit == nil || *merged.PayloadCraftMaxLimit != 320 || merged.StealthMaxConcurrent == nil || *merged.StealthMaxConcurrent != 12 || merged.StealthSuppressBrute == nil || *merged.StealthSuppressBrute {
		t.Fatalf("unexpected merged overrides: %+v", merged)
	}

	prof := ResolveCapabilityProfileFull(18, "strict", merged, &ProtectionGuardConfig{
		ProviderGuardMode:    GuardModeOn,
		TargetBanGuardMode:   GuardModeOff,
		UnlimitedStallCutoff: 6,
	})
	if !prof.IsKnobUnlimited(prof.CrawlerMaxPages) || prof.BypassProbeWaves != 14 || prof.PayloadCraftMaxLimit != 320 {
		t.Fatalf("overrides did not apply cleanly: %+v", prof)
	}
	if prof.StealthMaxConcurrent != 12 || prof.StealthMaxRPS != 15.5 || prof.StealthJitterPct != 10 || prof.StealthBackoffMinMs != 500 || prof.StealthBackoffMaxMs != 2500 || prof.StealthSuppressBrute {
		t.Fatalf("stealth overrides did not apply cleanly: %+v", prof)
	}
	if !prof.Protection.ProviderGuardEnabled || prof.Protection.TargetBanGuardEnabled || prof.Protection.UnlimitedStallCutoff != 6 {
		t.Fatalf("protection config did not normalize as requested: %+v", prof.Protection)
	}

	schema := CapabilitySchema()
	if len(schema.Knobs) == 0 || len(schema.StealthPresets) < 3 || schema.MaxSliderLevel != 20 {
		t.Fatalf("unexpected CapabilitySchema: %+v", schema)
	}
	for _, k := range schema.Knobs {
		if !k.AllowZero {
			t.Fatalf("knob %q expected AllowZero=true, got false", k.Name)
		}
	}
}
