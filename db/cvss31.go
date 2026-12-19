package db

import (
	"fmt"
	"math"
	"regexp"
	"strings"
)

// CVSS31Result holds the parsed FIRST.org CVSS v3.1 base metrics, mathematically
// computed Base Score (0.0-10.0), standard qualitative rating, platform-specific
// rating label, and ARTEX internal severity bucket (info|low|medium|high|critical).
type CVSS31Result struct {
	Vector           string  `json:"vector"`
	Score            float64 `json:"score"`
	Rating           string  `json:"rating"`            // None | Low | Medium | High | Critical
	PlatformRating   string  `json:"platform_rating"`   // e.g. Intigriti "Exceptional (9.5 - 10.0)", Bugcrowd "P2 (Severe)"
	PlatformBandKey  string  `json:"platform_band_key"` // exceptional | critical | high | medium | low | info
	InternalSeverity string  `json:"internal_severity"` // info | low | medium | high | critical

	AV string `json:"av"`
	AC string `json:"ac"`
	PR string `json:"pr"`
	UI string `json:"ui"`
	S  string `json:"s"`
	C  string `json:"c"`
	I  string `json:"i"`
	A  string `json:"a"`
}

var reCVSS31VectorExtract = regexp.MustCompile(`(?i)\b(?:CVSS:3\.[01]/)?AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]\b`)

// ExtractCVSS31Vector returns the first CVSS 3.1 base vector embedded in text
// (canonicalized with the CVSS:3.1/ prefix), or "" if none is present.
func ExtractCVSS31Vector(text string) string {
	m := reCVSS31VectorExtract.FindString(text)
	if m == "" {
		return ""
	}
	up := strings.ToUpper(strings.TrimSpace(m))
	if strings.HasPrefix(up, "CVSS:3.0/") {
		return "CVSS:3.1/" + strings.TrimPrefix(up, "CVSS:3.0/")
	}
	if !strings.HasPrefix(up, "CVSS:3.1/") {
		return "CVSS:3.1/" + up
	}
	return up
}

// ParseAndScoreCVSS31 parses a FIRST.org CVSS v3.1 base vector string (with or
// without the leading "CVSS:3.1/") and computes the exact Base Score using the
// official FIRST.org CVSS v3.1 specification equations and Appendix A Roundup.
func ParseAndScoreCVSS31(rawVector, platform string) (*CVSS31Result, error) {
	s := strings.ToUpper(strings.TrimSpace(rawVector))
	if s == "" {
		return nil, fmt.Errorf("empty CVSS 3.1 vector")
	}
	s = strings.TrimPrefix(s, "CVSS:3.1/")
	s = strings.TrimPrefix(s, "CVSS:3.0/")

	parts := strings.Split(s, "/")
	metrics := make(map[string]string, 8)
	for _, p := range parts {
		kv := strings.SplitN(strings.TrimSpace(p), ":", 2)
		if len(kv) != 2 {
			continue
		}
		metrics[kv[0]] = kv[1]
	}

	av, ok := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}[metrics["AV"]]
	if !ok {
		return nil, fmt.Errorf("invalid or missing CVSS 3.1 metric AV=%q (want N|A|L|P)", metrics["AV"])
	}
	ac, ok := map[string]float64{"L": 0.77, "H": 0.44}[metrics["AC"]]
	if !ok {
		return nil, fmt.Errorf("invalid or missing CVSS 3.1 metric AC=%q (want L|H)", metrics["AC"])
	}
	scope := metrics["S"]
	if scope != "U" && scope != "C" {
		return nil, fmt.Errorf("invalid or missing CVSS 3.1 metric S=%q (want U|C)", scope)
	}
	var pr float64
	if scope == "U" {
		pr, ok = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}[metrics["PR"]]
	} else {
		pr, ok = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}[metrics["PR"]]
	}
	if !ok {
		return nil, fmt.Errorf("invalid or missing CVSS 3.1 metric PR=%q (want N|L|H)", metrics["PR"])
	}
	ui, ok := map[string]float64{"N": 0.85, "R": 0.62}[metrics["UI"]]
	if !ok {
		return nil, fmt.Errorf("invalid or missing CVSS 3.1 metric UI=%q (want N|R)", metrics["UI"])
	}
	ciaWeights := map[string]float64{"N": 0.0, "L": 0.22, "H": 0.56}
	c, ok := ciaWeights[metrics["C"]]
	if !ok {
		return nil, fmt.Errorf("invalid or missing CVSS 3.1 metric C=%q (want N|L|H)", metrics["C"])
	}
	i, ok := ciaWeights[metrics["I"]]
	if !ok {
		return nil, fmt.Errorf("invalid or missing CVSS 3.1 metric I=%q (want N|L|H)", metrics["I"])
	}
	a, ok := ciaWeights[metrics["A"]]
	if !ok {
		return nil, fmt.Errorf("invalid or missing CVSS 3.1 metric A=%q (want N|L|H)", metrics["A"])
	}

	// FIRST.org CVSS v3.1 Equations:
	// ISS = 1 - [(1 - Confidentiality) * (1 - Integrity) * (1 - Availability)]
	iss := 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	exploitability := 8.22 * av * ac * pr * ui

	var score float64
	if impact <= 0 {
		score = 0.0
	} else if scope == "U" {
		score = cvss31Roundup(math.Min(impact+exploitability, 10.0))
	} else {
		score = cvss31Roundup(math.Min(1.08*(impact+exploitability), 10.0))
	}

	canonical := fmt.Sprintf("CVSS:3.1/AV:%s/AC:%s/PR:%s/UI:%s/S:%s/C:%s/I:%s/A:%s",
		metrics["AV"], metrics["AC"], metrics["PR"], metrics["UI"],
		scope, metrics["C"], metrics["I"], metrics["A"])

	rating, internal := cvss31StandardRating(score)
	platRating, platBandKey := cvss31PlatformRating(score, platform)

	return &CVSS31Result{
		Vector:           canonical,
		Score:            score,
		Rating:           rating,
		PlatformRating:   platRating,
		PlatformBandKey:  platBandKey,
		InternalSeverity: internal,
		AV:               metrics["AV"],
		AC:               metrics["AC"],
		PR:               metrics["PR"],
		UI:               metrics["UI"],
		S:                scope,
		C:                metrics["C"],
		I:                metrics["I"],
		A:                metrics["A"],
	}, nil
}

// cvss31Roundup implements Appendix A of the FIRST.org CVSS v3.1 Specification
// to avoid binary floating-point rounding drift.
func cvss31Roundup(input float64) float64 {
	intInput := int(math.Round(input * 100000))
	if intInput%10000 == 0 {
		return float64(intInput) / 100000.0
	}
	return (math.Floor(float64(intInput)/10000.0) + 1.0) / 10.0
}

func cvss31StandardRating(score float64) (rating string, internal string) {
	switch {
	case score <= 0.0:
		return "None", "info"
	case score < 4.0:
		return "Low", SeverityLow
	case score < 7.0:
		return "Medium", SeverityMedium
	case score < 9.0:
		return "High", SeverityHigh
	default:
		return "Critical", SeverityCritical
	}
}

func cvss31PlatformRating(score float64, platform string) (string, string) {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "intigriti":
		switch {
		case score <= 0.0:
			return "None (0.0)", "info"
		case score < 4.0:
			return "Low (0.1 - 3.9)", SeverityLow
		case score < 7.0:
			return "Medium (4.0 - 6.9)", SeverityMedium
		case score < 9.0:
			return "High (7.0 - 8.9)", SeverityHigh
		case score < 9.5:
			return "Critical (9.0 - 9.4)", SeverityCritical
		default:
			return "Exceptional (9.5 - 10.0)", "exceptional"
		}
	case "yeswehack":
		switch {
		case score <= 0.0:
			return "Informative (0.0)", "info"
		case score < 4.0:
			return "Low (0.1 - 3.9)", SeverityLow
		case score < 7.0:
			return "Medium (4.0 - 6.9)", SeverityMedium
		case score < 9.0:
			return "High (7.0 - 8.9)", SeverityHigh
		default:
			return "Critical (9.0 - 10.0)", SeverityCritical
		}
	case "hackerone":
		switch {
		case score <= 0.0:
			return "None (0.0)", "info"
		case score < 4.0:
			return "Low (0.1 - 3.9)", SeverityLow
		case score < 7.0:
			return "Medium (4.0 - 6.9)", SeverityMedium
		case score < 9.0:
			return "High (7.0 - 8.9)", SeverityHigh
		default:
			return "Critical (9.0 - 10.0)", SeverityCritical
		}
	case "bugcrowd":
		switch {
		case score <= 0.0:
			return "P5 (Informational)", "info"
		case score < 4.0:
			return "P4 (Low)", SeverityLow
		case score < 7.0:
			return "P3 (Moderate)", SeverityMedium
		case score < 9.0:
			return "P2 (Severe)", SeverityHigh
		default:
			return "P1 (Critical)", SeverityCritical
		}
	default:
		r, internal := cvss31StandardRating(score)
		return fmt.Sprintf("%s (%.1f)", r, score), internal
	}
}
