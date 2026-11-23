package intel

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Distro is an operating system release whose packages can be checked
// against the distribution's own advisories.
//
// A distribution patches the version it shipped instead of moving to a newer
// one, so an Ubuntu or Red Hat package version cannot be compared with the
// upstream project's advisories: curl 7.81.0 on Ubuntu 22.04 carries fixes
// that upstream only released in 8.x. Only the distribution's own data says
// which of its builds are fixed.
type Distro struct {
	// Family is ubuntu, debian, rhel or centos.
	Family string
	// Version is the release: 22.04, 12, 9.4, 7.
	Version string
	// Codename names a Debian or Ubuntu release in its archive: jammy, bookworm.
	Codename string
}

// The supported families.
const (
	FamilyUbuntu = "ubuntu"
	FamilyDebian = "debian"
	FamilyRHEL   = "rhel"
	FamilyCentOS = "centos"
)

var ubuntuCodenames = map[string]string{
	"18.04": "bionic", "20.04": "focal", "22.04": "jammy", "24.04": "noble", "24.10": "oracular",
	"25.04": "plucky", "25.10": "questing", "26.04": "resolute",
}

var debianCodenames = map[string]string{
	"10": "buster", "11": "bullseye", "12": "bookworm", "13": "trixie", "14": "forky",
}

var (
	distroVersion = regexp.MustCompile(`(\d+)(?:\.(\d+))?`)
	elTag         = regexp.MustCompile(`\bel(\d+)(?:[._](\d+))?\b`)
)

// SupportedDistros says, for messages, what ParseDistro accepts.
const SupportedDistros = "Ubuntu (18.04 and later), Debian (10 and later), Red Hat Enterprise Linux (7 and later) and CentOS (7 and 8)"

// ParseDistro reads a release however it is commonly written: "ubuntu 22.04",
// "Ubuntu-22.04", "jammy", "RedHatEnterpriseLinux 9.4", "rhel-9", "el9",
// "debian 12", "bookworm", "centos 7.9".
func ParseDistro(text string) (Distro, error) {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" {
		return Distro{}, fmt.Errorf("no distribution given; give one such as \"ubuntu 22.04\" or \"rhel 9.4\". Supported: %s", SupportedDistros)
	}
	for version, codename := range ubuntuCodenames {
		if strings.Contains(lower, codename) {
			return Distro{Family: FamilyUbuntu, Version: version, Codename: codename}, nil
		}
	}
	for version, codename := range debianCodenames {
		if strings.Contains(lower, codename) {
			return Distro{Family: FamilyDebian, Version: version, Codename: codename}, nil
		}
	}

	var family string
	switch squashed := strings.NewReplacer(" ", "", "-", "", "_", "").Replace(lower); {
	case strings.Contains(squashed, "ubuntu"):
		family = FamilyUbuntu
	case strings.Contains(squashed, "debian"):
		family = FamilyDebian
	case strings.Contains(squashed, "centos"):
		family = FamilyCentOS
	case strings.Contains(squashed, "redhat"), strings.Contains(squashed, "rhel"), elTag.MatchString(lower):
		family = FamilyRHEL
	default:
		return Distro{}, fmt.Errorf("%q is not a distribution this server can check. Supported: %s", text, SupportedDistros)
	}

	major, minor := "", ""
	if match := elTag.FindStringSubmatch(lower); match != nil && family == FamilyRHEL {
		major, minor = match[1], match[2]
	} else if match := distroVersion.FindStringSubmatch(lower); match != nil {
		major, minor = match[1], match[2]
	}
	if major == "" {
		return Distro{}, fmt.Errorf("%q has no release number; give one such as \"ubuntu 22.04\" or \"rhel 9\"", text)
	}

	switch family {
	case FamilyUbuntu:
		// Ubuntu releases are year.month; Defender writes 24.04 as 24.4.
		if minor == "" {
			return Distro{}, fmt.Errorf("%q: give the full Ubuntu release, such as 22.04", text)
		}
		if len(minor) == 1 {
			minor = "0" + minor
		}
		version := major + "." + minor
		codename, known := ubuntuCodenames[version]
		if !known {
			return Distro{}, fmt.Errorf("Ubuntu %s is not a release this server knows; known: 18.04 to 26.04", version)
		}
		return Distro{Family: family, Version: version, Codename: codename}, nil
	case FamilyDebian:
		codename, known := debianCodenames[major]
		if !known {
			return Distro{}, fmt.Errorf("Debian %s is not a release this server knows; known: 10 to 14", major)
		}
		return Distro{Family: family, Version: major, Codename: codename}, nil
	default:
		number, _ := strconv.Atoi(major)
		if family == FamilyRHEL && number < 7 || family == FamilyCentOS && (number < 7 || number > 8) {
			return Distro{}, fmt.Errorf("%q: only %s can be checked", text, SupportedDistros)
		}
		version := major
		if minor != "" {
			version += "." + minor
		}
		return Distro{Family: family, Version: version}, nil
	}
}

// Name is the release as people write it.
func (d Distro) Name() string {
	switch d.Family {
	case FamilyUbuntu:
		return "Ubuntu " + d.Version
	case FamilyDebian:
		return "Debian " + d.Version
	case FamilyCentOS:
		return "CentOS " + d.Version
	default:
		return "Red Hat Enterprise Linux " + d.Version
	}
}

// Major is the release's major number.
func (d Distro) Major() int {
	number, _ := strconv.Atoi(strings.SplitN(d.Version, ".", 2)[0])
	return number
}

// bySource says whether the distribution files advisories under the source
// package a binary package was built from (Debian, Ubuntu) rather than under
// the binary package itself (Red Hat).
func (d Distro) bySource() bool { return d.Family == FamilyUbuntu || d.Family == FamilyDebian }

// ecosystems are the OSV ecosystems that hold the release's advisories. A
// package is asked about in every one; it appears in only one of them.
func (d Distro) ecosystems() []string {
	switch d.Family {
	case FamilyUbuntu:
		if strings.HasSuffix(d.Version, ".04") && d.Major()%2 == 0 {
			return []string{"Ubuntu:" + d.Version + ":LTS"}
		}
		return []string{"Ubuntu:" + d.Version}
	case FamilyDebian:
		return []string{"Debian:" + d.Version}
	}
	// CentOS is rebuilt from Red Hat's sources with the same package
	// versions, so Red Hat's advisories say what is fixed and where.
	major := d.Major()
	switch {
	case major <= 7:
		return []string{fmt.Sprintf("Red Hat:enterprise_linux:%d::server", major)}
	case major <= 9:
		return []string{
			fmt.Sprintf("Red Hat:enterprise_linux:%d::baseos", major),
			fmt.Sprintf("Red Hat:enterprise_linux:%d::appstream", major),
			fmt.Sprintf("Red Hat:enterprise_linux:%d::crb", major),
		}
	}
	// From RHEL 10, advisories are filed under each minor release, and a
	// server on 10.3 may still run packages from 10.0, so every minor release
	// up to its own is asked about. Without a minor release, all of them are.
	last := 9
	if parts := strings.SplitN(d.Version, ".", 2); len(parts) == 2 {
		if minor, err := strconv.Atoi(parts[1]); err == nil {
			last = minor
		}
	}
	var out []string
	for minor := 0; minor <= last; minor++ {
		out = append(out, fmt.Sprintf("Red Hat:enterprise_linux:%d.%d", major, minor))
	}
	return out
}

// lifecycle is the release's product name in endoflife.date's data.
func (d Distro) lifecycle() string { return d.Family }

// recordIDKept says whether an advisory id from OSV is kept for this
// release. Ubuntu and Debian publish each flaw twice: once per CVE, with its
// status in every release whether fixed or not, and once per notice, for the
// fixes only. The per-CVE records are kept so that a flaw is counted once.
func (d Distro) recordIDKept(id string) bool {
	switch d.Family {
	case FamilyUbuntu:
		return strings.HasPrefix(id, "UBUNTU-CVE-")
	case FamilyDebian:
		return strings.HasPrefix(id, "DEBIAN-CVE-")
	}
	return true
}

// distroSeverity reads the distribution's own rating of a record for this
// release. Each distribution keeps it in a different place.
func distroSeverity(d Distro, vuln osvVuln) string {
	if rating := distroRating(d, vuln); rating != "unknown" {
		return rating
	}
	if rating := normalizeSeverity(vuln.DatabaseSpecific.Severity); rating != "unknown" {
		return rating
	}
	// Red Hat's records, and some others, carry only a CVSS vector.
	return vectorSeverity(vuln)
}

func distroRating(d Distro, vuln osvVuln) string {
	switch d.Family {
	case FamilyUbuntu:
		for _, rating := range vuln.Severity {
			if rating.Type == "Ubuntu" {
				if strings.EqualFold(rating.Score, "negligible") {
					return "low"
				}
				return normalizeSeverity(rating.Score)
			}
		}
	case FamilyDebian:
		ecosystems := d.ecosystems()
		for _, affected := range vuln.Affected {
			if affected.Package.Ecosystem == ecosystems[0] {
				urgency := strings.TrimRight(strings.ToLower(affected.EcosystemSpecific.Urgency), "*")
				if urgency == "unimportant" {
					return "low"
				}
				return normalizeSeverity(urgency)
			}
		}
	default:
		// "Important: curl security update"
		rating, _, found := strings.Cut(vuln.Summary, ":")
		if found {
			switch strings.ToLower(strings.TrimSpace(rating)) {
			case "critical":
				return "critical"
			case "important":
				return "high"
			case "moderate":
				return "medium"
			case "low":
				return "low"
			}
		}
	}
	return "unknown"
}

// sameBuildKind says whether a fixed Red Hat build is the kind of build
// installed. RHEL ships some software both as the release's default build and
// as module streams (nginx:1.22, nodejs:20), and an advisory for a stream
// names a fixed version like 1:1.22.1-5.module+el9.3.0+20438. That fix does
// not concern the default build, nor another stream, though its version may
// compare higher.
func sameBuildKind(installed, fixed string) bool {
	module := func(version string) bool {
		return strings.Contains(version, ".module+") || strings.Contains(version, ".module_")
	}
	if module(installed) != module(fixed) {
		return false
	}
	if !module(installed) {
		return true
	}
	return releaseLine(installed) == releaseLine(fixed)
}

// releaseLine is an RPM version's upstream major and minor: 1.22 for
// 1:1.22.1-5.module+el9.3.0.
func releaseLine(version string) string {
	if _, rest, found := strings.Cut(version, ":"); found {
		version = rest
	}
	upstream, _, _ := strings.Cut(version, "-")
	parts := strings.SplitN(upstream, ".", 3)
	return strings.Join(parts[:min(len(parts), 2)], ".")
}
