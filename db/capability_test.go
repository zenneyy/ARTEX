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
	if !fmax.Protection.ProviderGuardEnabled || !fmax.Protection.TargetBanGuardEnabled {
		t.Fatalf("expected both protection guards auto-enabled on FiniteMax, got %+v", fmax.Protection)
	}

	unlim := ResolveCapabilityProfile(CapabilityLevelUnlimited, "balanced")
	if unlim.Level != 22 || unlim.Tier != TierUnlimited || !unlim.IsUnlimited {
		t.Fatalf("expected Unlimited 22 profile, got %+v", unlim)
	}
	zeroKnobs := []int{
		unlim.MaxBlockedAutoRecover, unlim.ChainBridgeAttempts, unlim.FuzzPlateauStages,
		unlim.ValidatorWAFWaves, unlim.ValidatorCSPWaves, unlim.ValidatorDOMCandidates,
		unlim.APIFuzzMaxTotalRetries, unlim.APIFuzzWAFRetries, unlim.APIFuzzSchemaRetries,
		unlim.FuzzParamWaves, unlim.FuzzParamWaveSize, unlim.IntruderMaxRequests,
		unlim.CrawlerMaxPages, unlim.CrawlerMaxDepth, unlim.VariantFanoutMax,
		unlim.HarnessCompileRounds, unlim.RemediationRepairIters,
		unlim.BypassProbeWaves, unlim.PayloadCraftMaxLimit, unlim.PatchOuterWaves,
		unlim.PatchOracleProbes, unlim.CLIEvasiveRetries,
	}
	for i, v := range zeroKnobs {
		if v != 0 || !unlim.IsKnobUnlimited(v) {
			t.Fatalf("unlimited knob #%d expected 0 & IsKnobUnlimited=true, got %d", i, v)
		}
	}
	// Safety-bounded knobs retain finite caps even under Unlimited
	if unlim.ValidatorRateRetries != 100 || unlim.APIFuzzRateRetries != 50 || unlim.APIFuzzAuthRetries != 15 || unlim.PATTSearchLimit != 50 {
		t.Fatalf("expected bounded rate/auth/PATT caps in unlimited mode, got %+v", unlim)
	}
	if unlim.StealthMaxConcurrent != 3 || unlim.StealthMaxRPS != 2.0 || !unlim.StealthSuppressBrute {
		t.Fatalf("stealth=balanced should still enforce rate pacing in Unlimited mode, got %+v", unlim)
	}
	if !unlim.Protection.ProviderGuardEnabled || !unlim.Protection.TargetBanGuardEnabled || unlim.Protection.ProviderMinIntervalMs != 350 {
		t.Fatalf("expected stronger Unlimited protection defaults, got %+v", unlim.Protection)
	}
}

func TestCapabilityOverridesValidationAndMerge(t *testing.T) {
	zero := 0
	badRate := &CapabilityOverrides{ValidatorRateRetries: &zero}
	if _, err := NormalizeCapabilityOverrides(badRate); err == nil || !strings.Contains(err.Error(), "cannot be 0") {
		t.Fatalf("expected validator_rate_retries=0 to be rejected, got err=%v", err)
	}

	outOfRange := 999
	if _, err := NormalizeCapabilityOverrides(&CapabilityOverrides{BypassProbeWaves: &outOfRange}); err == nil {
		t.Fatalf("expected out-of-range bypass_probe_waves=999 error")
	}

	zeroPages := 0
	waves := 14
	base := &CapabilityOverrides{CrawlerMaxPages: &zeroPages, BypassProbeWaves: &waves}
	craft := 320
	overlay := &CapabilityOverrides{PayloadCraftMaxLimit: &craft}
	merged := MergeCapabilityOverrides(base, overlay)
	if merged == nil || merged.CrawlerMaxPages == nil || *merged.CrawlerMaxPages != 0 || merged.BypassProbeWaves == nil || *merged.BypassProbeWaves != 14 || merged.PayloadCraftMaxLimit == nil || *merged.PayloadCraftMaxLimit != 320 {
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
	if !prof.Protection.ProviderGuardEnabled || prof.Protection.TargetBanGuardEnabled || prof.Protection.UnlimitedStallCutoff != 6 {
		t.Fatalf("protection config did not normalize as requested: %+v", prof.Protection)
	}
}
