package intel

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// OSPackage is one installed operating system package, as an inventory such
// as Defender, Tenable or dpkg -l reports it.
type OSPackage struct {
	Name    string
	Version string
}

// OSPackageResult is what was found for one package, or for Debian and
// Ubuntu, for one source package and the installed packages built from it.
type OSPackageResult struct {
	Name         string     `json:"name" jsonschema:"the package; for Debian and Ubuntu, the source package that the distribution files advisories under"`
	Version      string     `json:"version" jsonschema:"the installed version that was checked"`
	Packages     []string   `json:"packages,omitempty" jsonschema:"Debian and Ubuntu: the installed packages built from this source package; updating them fixes it"`
	Counts       Counts     `json:"counts"`
	Total        int        `json:"totalAdvisories"`
	FixAvailable int        `json:"fixAvailable" jsonschema:"advisories that an update from the distribution fixes: install the distribution's updates"`
	NoFixYet     int        `json:"noFixYet" jsonschema:"advisories the distribution has not released a fix for; updating does not help yet"`
	Advisories   []Advisory `json:"advisories" jsonschema:"the most urgent advisories for this package, at most 3; use get_advisory for any other"`
}

// OSPackagesResult is the answer for the packages installed on one server or
// image.
type OSPackagesResult struct {
	Status  string  `json:"status" jsonschema:"affected: at least one package has advisories. no_known_advisories: every distribution package was checked and none has any. unknown: some or all could not be checked, or the release is no longer supported; never treat this as safe."`
	Reason  string  `json:"reason"`
	Distro  string  `json:"distro" jsonschema:"the release the packages were checked against"`
	Support Support `json:"support" jsonschema:"whether the release still receives security updates"`
	// Given counts distinct name and version pairs.
	Given        int `json:"given"`
	Checked      int `json:"checked" jsonschema:"packages looked up in the distribution's advisories"`
	Affected     int `json:"affected" jsonschema:"entries in packages: packages, or source packages, with at least one advisory"`
	Updatable    int `json:"updatable" jsonschema:"affected entries for which the distribution has released an update that fixes at least one advisory"`
	FixAvailable int `json:"fixAvailable" jsonschema:"advisories, across all packages, that installing the distribution's updates fixes"`
	NoFixYet     int `json:"noFixYet" jsonschema:"advisories, across all packages, that the distribution has not fixed yet"`
	// NotFromDistribution are packages the distribution's archive has never
	// published: software from a vendor's own repository, such as Docker or
	// Microsoft's packages. Their versions are the vendor's, so
	// check_component checks them.
	NotFromDistribution      []string              `json:"notFromDistribution" jsonschema:"Debian and Ubuntu: installed packages the distribution never published, at most 50: vendor software such as docker-ce or azure-cli. They were NOT checked here; check them by product with check_component."`
	NotFromDistributionCount int                   `json:"notFromDistributionCount"`
	FromOtherRelease         []OtherReleasePackage `json:"fromOtherRelease" jsonschema:"Debian and Ubuntu: packages built for another release of the distribution, usually left over from an upgrade, at most 50. This release's updates never replace them, so they get no security fixes: remove them if nothing needs them. They were not checked against this release's advisories."`
	FromOtherReleaseCount    int                   `json:"fromOtherReleaseCount"`
	Unresolved               int                   `json:"unresolved" jsonschema:"packages that could not be matched to their source package in time, and were not checked"`
	NoVersion                int                   `json:"noVersion" jsonschema:"packages given without a version, which cannot be checked"`
	Counts                   Counts                `json:"counts" jsonschema:"advisories across all affected packages"`
	Unranked                 int                   `json:"unranked" jsonschema:"advisories whose details were not fetched; counted as normal priority but may be worse"`
	Packages                 []OSPackageResult     `json:"packages" jsonschema:"affected packages, most urgent first"`
	Coverage                 []Coverage            `json:"coverage"`
}

const (
	maxNotFromDistribution  = 50
	sourceLookupConcurrency = 6
)

// OtherReleasePackage is an installed package built for another release.
type OtherReleasePackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Release string `json:"release" jsonschema:"the release it was built for, such as Ubuntu 20.04"`
}

// unit is one thing asked of OSV: a package, or a source package, at one
// version.
type unit struct {
	name, version string
	packages      []string
	ids           []string
	vulns         []osvVuln
	detailed      bool
}

var epochPrefix = regexp.MustCompile(`^(\d+):`)

// CheckOSPackages checks installed packages against the distribution's own
// advisories, which know about the fixes it copies into old versions.
func (c *Client) CheckOSPackages(ctx context.Context, d Distro, packages []OSPackage) OSPackagesResult {
	result := OSPackagesResult{Distro: d.Name(), NotFromDistribution: []string{}, FromOtherRelease: []OtherReleasePackage{}, Packages: []OSPackageResult{}, Coverage: []Coverage{}}

	// The release's own support status comes first: a release out of
	// support has no advisory saying so.
	support, _, err := c.support(ctx, Component{Name: d.Name(), Lifecycle: d.lifecycle(), Version: d.Version})
	result.Support = support
	if err != nil {
		result.Coverage = append(result.Coverage, Coverage{"endoflife.date", "failed", describe(err)})
	} else {
		result.Coverage = append(result.Coverage, Coverage{"endoflife.date", "checked", ""})
	}

	seen := map[string]bool{}
	var given []OSPackage
	for _, pkg := range packages {
		pkg.Name, pkg.Version = strings.TrimSpace(pkg.Name), strings.TrimSpace(pkg.Version)
		key := pkg.Name + "\x00" + pkg.Version
		if pkg.Name == "" || seen[key] {
			continue
		}
		seen[key] = true
		result.Given++
		if pkg.Version == "" {
			result.NoVersion++
			continue
		}
		given = append(given, pkg)
	}

	units, failed := c.units(ctx, d, given, &result)
	if failed {
		return result
	}
	ecosystems := d.ecosystems()

	// 1. Which advisories apply to each unit, in every ecosystem of the
	// release. The batch call returns ids only.
	if !c.askOSV(ctx, d, ecosystems, units, &result) {
		return result
	}

	// 2. Full records for the units with advisories, so they can be told
	// apart into fixed and not yet fixed, and ranked.
	var affected []*unit
	for _, u := range units {
		if len(u.ids) > 0 {
			affected = append(affected, u)
		}
	}
	c.detail(ctx, ecosystems, affected[:min(len(affected), maxDetailedPackages)])

	// 3. A version given without its epoch ("3.0.7-24.el9" for
	// "1:3.0.7-24.el9") compares as epoch 0 and matches advisories its
	// package fixed long ago. The records name the package's epoch, so those
	// units are asked again with it.
	var again []*unit
	for _, u := range affected {
		if !u.detailed || strings.Contains(u.version, ":") {
			continue
		}
		if epoch := recordedEpoch(u, ecosystems); epoch != "" && epoch != "0" {
			u.version = epoch + ":" + u.version
			u.ids, u.vulns, u.detailed = nil, nil, false
			again = append(again, u)
		}
	}
	if len(again) > 0 {
		c.detail(ctx, ecosystems, again)
		for _, u := range again {
			for _, vuln := range u.vulns {
				u.ids = append(u.ids, vuln.ID)
			}
		}
	}

	// 4. Per unit: one advisory per flaw, with the fix for this release.
	type entry struct {
		u      *unit
		merged *merger
	}
	var entries []entry
	var all []*Advisory
	for _, u := range units {
		if len(u.ids) == 0 {
			continue
		}
		merged := &merger{byID: map[string]*Advisory{}}
		if u.detailed {
			for _, vuln := range u.vulns {
				if !d.recordIDKept(vuln.ID) {
					continue
				}
				if advisory, applies := distroAdvisory(d, ecosystems, u, vuln); applies {
					merged.add(advisory)
				}
			}
		} else {
			for _, id := range u.ids {
				result.Unranked++
				merged.add(Advisory{ID: id, Title: id, Severity: "unknown", Sources: []string{"osv"},
					URL: "https://osv.dev/vulnerability/" + url.PathEscape(id), Note: "Details were not fetched; use get_advisory."})
			}
		}
		if len(merged.list) == 0 {
			continue
		}
		entries = append(entries, entry{u, merged})
		all = append(all, merged.list...)
	}
	result.Coverage = append(result.Coverage, c.enrich(ctx, all)...)

	for _, e := range entries {
		advisories := make([]Advisory, len(e.merged.list))
		for i, advisory := range e.merged.list {
			advisories[i] = *advisory
		}
		sortAdvisories(advisories)
		counts := Count(advisories)
		entry := OSPackageResult{Name: e.u.name, Version: e.u.version, Counts: counts, Total: len(advisories),
			Advisories: advisories[:min(len(advisories), advisoriesPerEntry)]}
		if d.bySource() {
			entry.Packages = e.u.packages
		}
		for _, advisory := range advisories {
			if len(advisory.FixedIn) > 0 {
				entry.FixAvailable++
			} else {
				entry.NoFixYet++
			}
		}
		result.Counts.Urgent += counts.Urgent
		result.Counts.High += counts.High
		result.Counts.Normal += counts.Normal
		result.Counts.Exploited += counts.Exploited
		result.Counts.PublicExploit += counts.PublicExploit
		result.FixAvailable += entry.FixAvailable
		result.NoFixYet += entry.NoFixYet
		if entry.FixAvailable > 0 {
			result.Updatable++
		}
		result.Packages = append(result.Packages, entry)
	}
	result.Affected = len(result.Packages)
	sort.SliceStable(result.Packages, func(i, j int) bool {
		a, b := result.Packages[i].Counts, result.Packages[j].Counts
		switch {
		case a.Exploited != b.Exploited:
			return a.Exploited > b.Exploited
		case a.Urgent != b.Urgent:
			return a.Urgent > b.Urgent
		case a.High != b.High:
			return a.High > b.High
		case result.Packages[i].FixAvailable != result.Packages[j].FixAvailable:
			return result.Packages[i].FixAvailable > result.Packages[j].FixAvailable
		}
		return a.Normal > b.Normal
	})
	result.Status, result.Reason = osStatus(d, &result)
	return result
}

// units turns the installed packages into what OSV is asked about. For
// Debian and Ubuntu that is the source packages they were built from.
// failed is true when nothing can be checked, and the result says why.
func (c *Client) units(ctx context.Context, d Distro, given []OSPackage, result *OSPackagesResult) (units []*unit, failed bool) {
	byKey := map[string]*unit{}
	addUnit := func(name, version, installed string) {
		key := name + "\x00" + version
		if byKey[key] == nil {
			byKey[key] = &unit{name: name, version: version}
			units = append(units, byKey[key])
		}
		byKey[key].packages = appendUnique(byKey[key].packages, installed)
		result.Checked++
	}
	if !d.bySource() {
		for _, pkg := range given {
			addUnit(pkg.Name, pkg.Version, pkg.Name)
		}
		return units, false
	}

	index, err := c.debIndexFor(ctx, d)
	if err != nil {
		result.Coverage = append(result.Coverage, Coverage{"package-index", "failed", describe(err)})
		result.Unresolved = len(given)
		result.Status = StatusUnknown
		result.Reason = fmt.Sprintf("The packages could not be checked: %s's package index, which says which source package each was built from, could not be downloaded. Do not treat this as safe.", d.Name())
		return nil, true
	}
	result.Coverage = append(result.Coverage, Coverage{"package-index", "checked", fmt.Sprintf("%d index files, %d packages", index.files, len(index.binaries))})

	type pending struct {
		pkg   OSPackage
		known bool
	}
	var unsettled []pending
	for _, pkg := range given {
		source, sourceVersion, known, settled := index.sourceOf(pkg.Name, pkg.Version)
		if settled {
			addUnit(source, sourceVersion, pkg.Name)
		} else {
			unsettled = append(unsettled, pending{pkg, known})
		}
	}

	// The builds the index does not hold: older builds since replaced, and
	// packages the distribution never published.
	type answer struct {
		source, version, release string
		found                    bool
		err                      error
	}
	answers := make([]answer, len(unsettled))
	var wait sync.WaitGroup
	slots := make(chan struct{}, sourceLookupConcurrency)
	for i, p := range unsettled {
		if i >= maxSourceLookups {
			answers[i].err = fmt.Errorf("more than %d packages needed a lookup", maxSourceLookups)
			continue
		}
		wait.Add(1)
		go func() {
			defer wait.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			a := &answers[i]
			a.source, a.version, a.release, a.found, a.err = c.lookupSource(ctx, d, p.pkg.Name, p.pkg.Version)
		}()
	}
	wait.Wait()
	lookups, lookupFailures := 0, 0
	for i, p := range unsettled {
		a := answers[i]
		switch {
		case a.err != nil:
			result.Unresolved++
			lookupFailures++
		case a.found && a.release != "":
			lookups++
			result.FromOtherReleaseCount++
			if len(result.FromOtherRelease) < maxNotFromDistribution {
				result.FromOtherRelease = append(result.FromOtherRelease, OtherReleasePackage{Name: p.pkg.Name, Version: p.pkg.Version, Release: a.release})
			}
		case a.found:
			lookups++
			addUnit(a.source, a.version, p.pkg.Name)
		default:
			lookups++
			result.NotFromDistributionCount++
			if len(result.NotFromDistribution) < maxNotFromDistribution {
				result.NotFromDistribution = append(result.NotFromDistribution, p.pkg.Name)
			}
		}
	}
	if len(unsettled) > 0 {
		service := "launchpad"
		if d.Family == FamilyDebian {
			service = "snapshot.debian.org"
		}
		status, detail := "checked", fmt.Sprintf("%d packages not in the current index looked up", lookups)
		if lookupFailures > 0 {
			status, detail = "failed", fmt.Sprintf("%d looked up, %d could not be", lookups, lookupFailures)
		}
		result.Coverage = append(result.Coverage, Coverage{service, status, detail})
	}
	return units, false
}

// askOSV fills in each unit's advisory ids. It returns false when the
// database could not be asked, and the result then says so.
func (c *Client) askOSV(ctx context.Context, d Distro, ecosystems []string, units []*unit, result *OSPackagesResult) bool {
	type question struct {
		u         *unit
		ecosystem string
	}
	var questions []question
	for _, u := range units {
		for _, ecosystem := range ecosystems {
			questions = append(questions, question{u, ecosystem})
		}
	}
	incomplete := 0
	for start := 0; start < len(questions); start += osvBatchSize {
		group := questions[start:min(start+osvBatchSize, len(questions))]
		queries := make([]map[string]any, len(group))
		for i, q := range group {
			queries[i] = map[string]any{"package": map[string]string{"ecosystem": q.ecosystem, "name": q.u.name}, "version": q.u.version}
		}
		var response struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
				NextPageToken string `json:"next_page_token"`
			} `json:"results"`
		}
		_, err := c.fetch(ctx, request{method: "POST", url: c.Endpoints.OSV + "/v1/querybatch", body: map[string]any{"queries": queries}, ttl: ttlOSV}, &response)
		if err == nil && len(response.Results) != len(group) {
			err = fmt.Errorf("the advisory database answered for a different number of packages than were asked about")
		}
		if err != nil {
			result.Coverage = append(result.Coverage, Coverage{"osv", "failed", describe(err)})
			result.Status = StatusUnknown
			result.Reason = "The packages could not be checked: the advisory database could not be reached. Do not treat this as safe."
			return false
		}
		for i, entry := range response.Results {
			for _, vuln := range entry.Vulns {
				if d.recordIDKept(vuln.ID) {
					group[i].u.ids = appendUnique(group[i].u.ids, vuln.ID)
				}
			}
			if entry.NextPageToken != "" {
				incomplete++
			}
		}
	}
	detail := fmt.Sprintf("%d lookups in %s", len(questions), strings.Join(ecosystems, ", "))
	if incomplete > 0 {
		detail += fmt.Sprintf("; %d had more advisories than one page holds, so their lists are partial", incomplete)
	}
	result.Coverage = append(result.Coverage, Coverage{"osv", "checked", detail})
	return true
}

// detail fetches the full records for each unit in every ecosystem, a few
// units at a time. A unit whose records cannot all be fetched is left
// undetailed, and its advisories are then counted unranked.
func (c *Client) detail(ctx context.Context, ecosystems []string, units []*unit) {
	var wait sync.WaitGroup
	slots := make(chan struct{}, detailConcurrency)
	for _, u := range units {
		wait.Add(1)
		go func() {
			defer wait.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			var vulns []osvVuln
			for _, ecosystem := range ecosystems {
				found, err := c.osvQueryAll(ctx, map[string]any{"package": map[string]string{"ecosystem": ecosystem, "name": u.name}, "version": u.version})
				if err != nil {
					return
				}
				vulns = append(vulns, found...)
			}
			u.vulns, u.detailed = vulns, true
		}()
	}
	wait.Wait()
}

// osvQueryAll asks one query and follows its pages.
func (c *Client) osvQueryAll(ctx context.Context, query map[string]any) ([]osvVuln, error) {
	var vulns []osvVuln
	for page := 0; page < maxPages; page++ {
		var response struct {
			Vulns         []osvVuln `json:"vulns"`
			NextPageToken string    `json:"next_page_token"`
		}
		if _, err := c.fetch(ctx, request{method: "POST", url: c.Endpoints.OSV + "/v1/query", body: query, ttl: ttlOSV}, &response); err != nil {
			return nil, err
		}
		vulns = append(vulns, response.Vulns...)
		if response.NextPageToken == "" {
			break
		}
		query["page_token"] = response.NextPageToken
	}
	return vulns, nil
}

// recordedEpoch is the epoch the unit's records give its fixed versions,
// when they agree on one.
func recordedEpoch(u *unit, ecosystems []string) string {
	epoch := ""
	for _, vuln := range u.vulns {
		for _, fixed := range fixedIn(vuln, u.name, ecosystems) {
			match := epochPrefix.FindStringSubmatch(fixed)
			found := "0"
			if match != nil {
				found = match[1]
			}
			if epoch != "" && epoch != found {
				return ""
			}
			epoch = found
		}
	}
	return epoch
}

// fixedIn are the versions that fix the record for this package in the
// release's ecosystems; empty when the distribution has not fixed it.
func fixedIn(vuln osvVuln, name string, ecosystems []string) []string {
	var fixed []string
	for _, affected := range vuln.Affected {
		if !strings.EqualFold(affected.Package.Name, name) || !contains(ecosystems, affected.Package.Ecosystem) {
			continue
		}
		for _, r := range affected.Ranges {
			for _, event := range r.Events {
				fixed = appendUnique(fixed, event.Fixed)
			}
		}
	}
	return fixed
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// distroAdvisory turns one record into an advisory for the unit. applies is
// false when the record concerns a different build of the package.
func distroAdvisory(d Distro, ecosystems []string, u *unit, vuln osvVuln) (advisory Advisory, applies bool) {
	fixed := fixedIn(vuln, u.name, ecosystems)
	if !d.bySource() && len(fixed) > 0 {
		var kept []string
		for _, version := range fixed {
			if sameBuildKind(u.version, version) {
				kept = append(kept, version)
			}
		}
		if len(kept) == 0 {
			return Advisory{}, false
		}
		fixed = kept
	}
	var aliases []string
	for _, id := range append(append([]string{}, vuln.Upstream...), vuln.Aliases...) {
		// A distribution's per-CVE record lists itself and its notices
		// upstream; only the CVE ids identify the flaw elsewhere.
		if strings.HasPrefix(id, "CVE-") || strings.HasPrefix(id, "GHSA-") {
			aliases = appendUnique(aliases, id)
		}
	}
	advisory = Advisory{
		ID: vuln.ID, Aliases: aliases, Title: vuln.title(), Severity: distroSeverity(d, vuln),
		FixedIn: fixed, Published: vuln.Published, Sources: []string{"osv"},
		URL: "https://osv.dev/vulnerability/" + url.PathEscape(vuln.ID),
	}
	switch {
	case d.Family == FamilyCentOS && len(advisory.FixedIn) > 0:
		advisory.Note = fmt.Sprintf("Red Hat fixed this in RHEL %d; CentOS %d no longer receives updates, so updating does not fix it.", d.Major(), d.Major())
	case len(advisory.FixedIn) == 0:
		advisory.Note = d.Name() + " has not released a fix for this yet."
	}
	return advisory, true
}

// osStatus is the overall answer and its explanation.
func osStatus(d Distro, result *OSPackagesResult) (string, string) {
	var notes []string
	switch {
	case d.Family == FamilyCentOS:
		notes = append(notes, fmt.Sprintf("CentOS %d is checked against Red Hat's advisories for RHEL %d, which it was rebuilt from. CentOS %d is end of life and receives no updates, so none of these can be fixed by updating; the server needs a supported release.", d.Major(), d.Major(), d.Major()))
	case result.Support.Status == SupportEnded:
		notes = append(notes, fmt.Sprintf("%s is end of life since %s: flaws found since then are not fixed, and may not be listed here.", d.Name(), result.Support.EndOfLife))
	}
	if result.FromOtherReleaseCount > 0 {
		example := result.FromOtherRelease[0]
		notes = append(notes, fmt.Sprintf("%d packages were built for another release (such as %s, from %s) and get no updates on %s: remove them if nothing needs them.", result.FromOtherReleaseCount, example.Name, example.Release, d.Name()))
	}
	if result.NotFromDistributionCount > 0 {
		notes = append(notes, fmt.Sprintf("%d packages are not from %s's archive and were not checked here; check them by product with check_component.", result.NotFromDistributionCount, d.Name()))
	}
	unchecked := result.Unresolved + result.NoVersion + result.FromOtherReleaseCount
	if unchecked > 0 {
		if result.NoVersion+result.Unresolved > 0 {
			notes = append(notes, fmt.Sprintf("%d packages could not be checked (%d without a version, %d not matched to a source package).", result.NoVersion+result.Unresolved, result.NoVersion, result.Unresolved))
		}
	}
	tail := ""
	if len(notes) > 0 {
		tail = " " + strings.Join(notes, " ")
	}

	switch {
	case result.Affected > 0:
		text := fmt.Sprintf("%d of %d checked packages have advisories in %s's own data. %d advisories are fixed by an update the distribution has released, across %d packages; %d have no fix released yet.",
			result.Affected, result.Checked, d.Name(), result.FixAvailable, result.Updatable, result.NoFixYet)
		return StatusAffected, text + tail
	case result.Checked == 0:
		return StatusUnknown, "Nothing could be checked." + tail + " Do not treat this as safe."
	case unchecked > 0 || result.Support.Status == SupportEnded || d.Family == FamilyCentOS:
		return StatusUnknown, fmt.Sprintf("The %d packages checked have no advisories in %s's data.", result.Checked, d.Name()) + tail + " Do not treat this as safe."
	default:
		return StatusNoKnown, fmt.Sprintf("All %d packages were checked against %s's own advisories by exact version and none has a known advisory.", result.Checked, d.Name()) + tail
	}
}
