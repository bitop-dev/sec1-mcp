package intel

import (
	"math"
	"strings"
)

// cvss3Score computes a CVSS 3.0 or 3.1 base score from its vector, following
// FIRST's specification. ok is false when the vector is not a complete
// version 3 base vector.
func cvss3Score(vector string) (score float64, ok bool) {
	parts := strings.Split(vector, "/")
	if len(parts) < 9 || !strings.HasPrefix(parts[0], "CVSS:3.") {
		return 0, false
	}
	metrics := map[string]string{}
	for _, part := range parts[1:] {
		name, value, found := strings.Cut(part, ":")
		if found {
			metrics[name] = value
		}
	}
	weights := map[string]map[string]float64{
		"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
		"AC": {"L": 0.77, "H": 0.44},
		"UI": {"N": 0.85, "R": 0.62},
		"C":  {"H": 0.56, "L": 0.22, "N": 0},
		"I":  {"H": 0.56, "L": 0.22, "N": 0},
		"A":  {"H": 0.56, "L": 0.22, "N": 0},
	}
	value := map[string]float64{}
	for name, table := range weights {
		weight, known := table[metrics[name]]
		if !known {
			return 0, false
		}
		value[name] = weight
	}
	changed := metrics["S"] == "C"
	if !changed && metrics["S"] != "U" {
		return 0, false
	}
	privileges := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if changed {
		privileges = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	pr, known := privileges[metrics["PR"]]
	if !known {
		return 0, false
	}

	iss := 1 - (1-value["C"])*(1-value["I"])*(1-value["A"])
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	exploitability := 8.22 * value["AV"] * value["AC"] * pr * value["UI"]
	if changed {
		return roundUp(math.Min(1.08*(impact+exploitability), 10)), true
	}
	return roundUp(math.Min(impact+exploitability, 10)), true
}

// roundUp is CVSS 3.1's rounding: the smallest one-decimal number not below
// the input, computed so that floating point error cannot add a tenth.
func roundUp(x float64) float64 {
	whole := int64(math.Round(x * 100000))
	if whole%10000 == 0 {
		return float64(whole) / 100000
	}
	return (math.Floor(float64(whole)/10000) + 1) / 10
}

// cvssSeverity names a base score's band.
func cvssSeverity(score float64) string {
	switch {
	case score >= 9:
		return "critical"
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	case score > 0:
		return "low"
	}
	return "unknown"
}

// vectorSeverity is the band of the highest CVSS 3 score in a record.
func vectorSeverity(vuln osvVuln) string {
	best, found := 0.0, false
	for _, rating := range vuln.Severity {
		if rating.Type != "CVSS_V3" {
			continue
		}
		if score, ok := cvss3Score(rating.Score); ok && (!found || score > best) {
			best, found = score, true
		}
	}
	if !found {
		return "unknown"
	}
	return cvssSeverity(best)
}
