package intel

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

// osFake stands in for the archive, Launchpad, OSV and the enrichment
// sources, for checks of installed operating system packages.
type osFake struct {
	t            *testing.T
	indexDown    bool
	launchpad    atomic.Int32
	ecosystems   []string
	indexFetches atomic.Int32
}

// Records as the distributions publish them: per CVE for Ubuntu, with the
// rating in severity; per advisory for Red Hat, with only a CVSS vector.
var osRecords = map[string]map[string]any{
	"UBUNTU-CVE-2026-0001": {"id": "UBUNTU-CVE-2026-0001", "upstream": []string{"CVE-2026-0001"}, "details": "curl flaw",
		"severity": []map[string]string{{"type": "Ubuntu", "score": "high"}},
		"affected": []map[string]any{
			{"package": map[string]string{"ecosystem": "Ubuntu:22.04:LTS", "name": "curl"}, "ranges": []map[string]any{{"events": []map[string]string{{"introduced": "0"}, {"fixed": "7.81.0-1ubuntu1.14"}}}}},
			{"package": map[string]string{"ecosystem": "Ubuntu:24.04:LTS", "name": "curl"}, "ranges": []map[string]any{{"events": []map[string]string{{"introduced": "0"}, {"fixed": "8.5.0-2ubuntu10.1"}}}}},
		}},
	"USN-9999-1": {"id": "USN-9999-1", "upstream": []string{"CVE-2026-0001", "UBUNTU-CVE-2026-0001"}, "summary": "curl vulnerabilities",
		"affected": []map[string]any{{"package": map[string]string{"ecosystem": "Ubuntu:22.04:LTS", "name": "curl"}, "ranges": []map[string]any{{"events": []map[string]string{{"introduced": "0"}, {"fixed": "7.81.0-1ubuntu1.14"}}}}}}},
	"UBUNTU-CVE-2026-0002": {"id": "UBUNTU-CVE-2026-0002", "upstream": []string{"CVE-2026-0002"}, "details": "glibc flaw nobody fixed",
		"severity": []map[string]string{{"type": "Ubuntu", "score": "negligible"}},
		"affected": []map[string]any{{"package": map[string]string{"ecosystem": "Ubuntu:22.04:LTS", "name": "glibc"}, "ranges": []map[string]any{{"events": []map[string]string{{"introduced": "0"}}}}}}},
	"UBUNTU-CVE-2026-0003": {"id": "UBUNTU-CVE-2026-0003", "upstream": []string{"CVE-2026-0003"}, "details": "kernel flaw",
		"severity": []map[string]string{{"type": "Ubuntu", "score": "medium"}},
		"affected": []map[string]any{{"package": map[string]string{"ecosystem": "Ubuntu:22.04:LTS", "name": "linux"}, "ranges": []map[string]any{{"events": []map[string]string{{"introduced": "0"}, {"fixed": "5.15.0-100.110"}}}}}}},
	"RHSA-2026:0010": {"id": "RHSA-2026:0010", "upstream": []string{"CVE-2026-0010"}, "summary": "Red Hat Security Advisory: openssl security update",
		"severity": []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
		"affected": []map[string]any{{"package": map[string]string{"ecosystem": "Red Hat:enterprise_linux:9::baseos", "name": "openssl"}, "ranges": []map[string]any{{"events": []map[string]string{{"introduced": "0"}, {"fixed": "1:3.0.7-28.el9_4"}}}}}}},
	"RHSA-2026:0020": {"id": "RHSA-2026:0020", "upstream": []string{"CVE-2026-0020"}, "summary": "Red Hat Security Advisory: nginx:1.22 security update",
		"severity": []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}},
		"affected": []map[string]any{{"package": map[string]string{"ecosystem": "Red Hat:enterprise_linux:9::appstream", "name": "nginx"}, "ranges": []map[string]any{{"events": []map[string]string{{"introduced": "0"}, {"fixed": "1:1.22.1-5.module+el9.3.0+20438+032561a0"}}}}}}},
	"RHSA-2026:0021": {"id": "RHSA-2026:0021", "upstream": []string{"CVE-2026-0021"}, "summary": "Red Hat Security Advisory: nginx security update",
		"severity": []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"}},
		"affected": []map[string]any{{"package": map[string]string{"ecosystem": "Red Hat:enterprise_linux:9::appstream", "name": "nginx"}, "ranges": []map[string]any{{"events": []map[string]string{{"introduced": "0"}, {"fixed": "1:1.20.1-14.el9_2.1"}}}}}}},
}

// osAffects says which records OSV would return for a package at a version
// in an ecosystem.
func osAffects(ecosystem, name, version string) []string {
	switch {
	case ecosystem == "Ubuntu:22.04:LTS" && name == "curl" && version == "7.81.0-1ubuntu1.10":
		return []string{"UBUNTU-CVE-2026-0001", "USN-9999-1"}
	case ecosystem == "Ubuntu:22.04:LTS" && name == "glibc":
		return []string{"UBUNTU-CVE-2026-0002"}
	case ecosystem == "Ubuntu:22.04:LTS" && name == "linux" && version == "5.15.0-91.101":
		return []string{"UBUNTU-CVE-2026-0003"}
	case ecosystem == "Red Hat:enterprise_linux:9::baseos" && name == "openssl" && version == "3.0.7-24.el9":
		// Without its epoch the version compares as 0:, below every fix.
		return []string{"RHSA-2026:0010"}
	case ecosystem == "Red Hat:enterprise_linux:9::baseos" && name == "openssl" && version == "1:3.0.7-24.el9":
		return []string{"RHSA-2026:0010"}
	case ecosystem == "Red Hat:enterprise_linux:9::appstream" && name == "nginx":
		return []string{"RHSA-2026:0020", "RHSA-2026:0021"}
	}
	return nil
}

func packagesFile(t *testing.T, stanzas string) []byte {
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	if _, err := writer.Write([]byte(stanzas)); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	return buffer.Bytes()
}

func (f *osFake) client() *Client {
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, value any) { _ = json.NewEncoder(w).Encode(value) }

	jammyMain := packagesFile(f.t, strings.Join([]string{
		"Package: curl\nVersion: 7.81.0-1ubuntu1.30\n",
		"Package: libcurl4\nSource: curl\nVersion: 7.81.0-1ubuntu1.30\n",
		"Package: libc6\nSource: glibc\nVersion: 2.35-0ubuntu3.18\n",
		"Package: grub-efi-amd64-signed\nSource: grub2-signed (1.187.12)\nVersion: 1.187.12+2.06-2ubuntu14.8\n",
	}, "\n"))
	mux.HandleFunc("/ubuntu/dists/", func(w http.ResponseWriter, r *http.Request) {
		f.indexFetches.Add(1)
		if f.indexDown {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/ubuntu/dists/jammy/main/binary-amd64/Packages.gz" {
			_, _ = w.Write(jammyMain)
			return
		}
		http.NotFound(w, r)
	})
	// Launchpad knows an older kernel build the index no longer lists, and
	// nothing of a vendor's package.
	mux.HandleFunc("/launchpad/ubuntu/+archive/primary", func(w http.ResponseWriter, r *http.Request) {
		f.launchpad.Add(1)
		entries := []map[string]string{}
		series := r.URL.Query().Get("distro_arch_series")
		switch r.URL.Query().Get("binary_name") {
		case "linux-image-5.15.0-91-generic":
			if series == "" || strings.HasSuffix(series, "/ubuntu/jammy/amd64") {
				entries = append(entries, map[string]string{"source_package_name": "linux", "source_package_version": "5.15.0-91.101", "distro_arch_series_link": "https://lp.invalid/ubuntu/jammy/amd64"})
			}
		case "libssl1.1":
			// Built for 20.04 only: left over from an upgrade.
			if series == "" {
				entries = append(entries, map[string]string{"source_package_name": "openssl", "source_package_version": "1.1.1f-1ubuntu2.15", "distro_arch_series_link": "https://lp.invalid/ubuntu/focal/amd64"})
			}
		}
		reply(w, map[string]any{"entries": entries})
	})

	type query struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Version string `json:"version"`
	}
	mux.HandleFunc("/osv/v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Queries []query `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		results := []map[string]any{}
		for _, q := range body.Queries {
			f.ecosystems = appendUnique(f.ecosystems, q.Package.Ecosystem)
			vulns := []map[string]string{}
			for _, id := range osAffects(q.Package.Ecosystem, q.Package.Name, q.Version) {
				vulns = append(vulns, map[string]string{"id": id})
			}
			results = append(results, map[string]any{"vulns": vulns})
		}
		reply(w, map[string]any{"results": results})
	})
	mux.HandleFunc("/osv/v1/query", func(w http.ResponseWriter, r *http.Request) {
		var q query
		_ = json.NewDecoder(r.Body).Decode(&q)
		vulns := []map[string]any{}
		for _, id := range osAffects(q.Package.Ecosystem, q.Package.Name, q.Version) {
			vulns = append(vulns, osRecords[id])
		}
		reply(w, map[string]any{"vulns": vulns})
	})

	lifecycle := map[string][]map[string]any{
		"ubuntu": {{"name": "22.04", "isEol": false, "eolFrom": "2027-06-01"}},
		"rhel":   {{"name": "9", "isEol": false, "eolFrom": "2032-05-31"}},
		"centos": {{"name": "7", "isEol": true, "eolFrom": "2024-06-30"}},
	}
	mux.HandleFunc("/lifecycle/", func(w http.ResponseWriter, r *http.Request) {
		product := strings.Trim(strings.TrimPrefix(r.URL.Path, "/lifecycle/"), "/")
		reply(w, map[string]any{"result": map[string]any{"releases": lifecycle[product]}})
	})
	mux.HandleFunc("/kev", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{"vulnerabilities": []map[string]string{{"cveID": "CVE-2026-0001", "vendorProject": "curl", "product": "curl", "dateAdded": "2026-11-01"}}})
	})
	mux.HandleFunc("/epss", func(w http.ResponseWriter, r *http.Request) { reply(w, map[string]any{"data": []any{}}) })
	mux.HandleFunc("/nuclei", func(w http.ResponseWriter, r *http.Request) {})
	mux.HandleFunc("/metasploit", func(w http.ResponseWriter, r *http.Request) { reply(w, map[string]any{}) })

	server := httptest.NewServer(mux)
	f.t.Cleanup(server.Close)
	return &Client{
		HTTP:  server.Client(),
		Cache: NewCache(""),
		Endpoints: Endpoints{
			OSV: server.URL + "/osv", KEV: server.URL + "/kev", EPSS: server.URL + "/epss", Lifecycle: server.URL + "/lifecycle",
			Nuclei: server.URL + "/nuclei", Metasploit: server.URL + "/metasploit",
			UbuntuArchive: server.URL + "/ubuntu", Launchpad: server.URL + "/launchpad",
		},
	}
}

func osEntry(t *testing.T, result OSPackagesResult, name string) OSPackageResult {
	t.Helper()
	for _, entry := range result.Packages {
		if entry.Name == name {
			return entry
		}
	}
	t.Fatalf("no entry for %s in %+v", name, result.Packages)
	return OSPackageResult{}
}

func TestUbuntuPackagesAreCheckedBySourcePackage(t *testing.T) {
	f := &osFake{t: t}
	client := f.client()
	result := client.CheckOSPackages(context.Background(), Distro{Family: FamilyUbuntu, Version: "22.04", Codename: "jammy"}, []OSPackage{
		{"curl", "7.81.0-1ubuntu1.30"},     // current: nothing applies
		{"libcurl4", "7.81.0-1ubuntu1.10"}, // an old build of the same source
		{"libc6", "2.35-0ubuntu3.18"},
		{"grub-efi-amd64-signed", "1.187.12+2.06-2ubuntu14.8"},
		{"linux-image-5.15.0-91-generic", "5.15.0-91.101"}, // no longer in the index
		{"docker-ce", "5:27.0.3-1~ubuntu.22.04~jammy"},     // a vendor's package
		{"libssl1.1", "1.1.1f-1ubuntu2.15"},                // left over from Ubuntu 20.04
		{"tzdata", ""},
		{"libc6", "2.35-0ubuntu3.18"}, // the same again
	})
	if result.Status != StatusAffected {
		t.Fatalf("status = %q (%s)", result.Status, result.Reason)
	}
	if result.Given != 8 || result.NoVersion != 1 || result.Checked != 5 {
		t.Errorf("given %d, no version %d, checked %d", result.Given, result.NoVersion, result.Checked)
	}
	if !reflect.DeepEqual(result.NotFromDistribution, []string{"docker-ce"}) || result.NotFromDistributionCount != 1 {
		t.Errorf("notFromDistribution = %v", result.NotFromDistribution)
	}
	// The three builds the index does not hold are asked about in the
	// server's own release, and those not found there, in any release.
	if f.launchpad.Load() != 5 {
		t.Errorf("Launchpad was asked %d times, want 5", f.launchpad.Load())
	}
	if !reflect.DeepEqual(result.FromOtherRelease, []OtherReleasePackage{{"libssl1.1", "1.1.1f-1ubuntu2.15", "Ubuntu 20.04"}}) {
		t.Errorf("a package built for another release must be named as such, not checked against this release's fixes: %+v", result.FromOtherRelease)
	}
	for _, entry := range result.Packages {
		if entry.Name == "openssl" {
			t.Errorf("libssl1.1 was checked against 22.04's openssl: %+v", entry)
		}
	}

	curl := osEntry(t, result, "curl")
	// The notice and the per-CVE record describe one flaw: counted once.
	if curl.Version != "7.81.0-1ubuntu1.10" || curl.Total != 1 || curl.FixAvailable != 1 || !reflect.DeepEqual(curl.Packages, []string{"libcurl4"}) {
		t.Errorf("curl = %+v", curl)
	}
	advisory := curl.Advisories[0]
	if advisory.ID != "UBUNTU-CVE-2026-0001" || advisory.Severity != "high" || !advisory.Exploited || advisory.Priority != "urgent" ||
		!reflect.DeepEqual(advisory.FixedIn, []string{"7.81.0-1ubuntu1.14"}) {
		t.Errorf("the curl advisory should carry Ubuntu's rating, the 22.04 fix only, and the CVE's exploited flag: %+v", advisory)
	}

	glibc := osEntry(t, result, "glibc")
	if glibc.NoFixYet != 1 || glibc.FixAvailable != 0 || glibc.Advisories[0].Severity != "low" || !strings.Contains(glibc.Advisories[0].Note, "has not released a fix") {
		t.Errorf("an unfixed flaw should say no fix is released yet: %+v", glibc)
	}
	if linux := osEntry(t, result, "linux"); !reflect.DeepEqual(linux.Packages, []string{"linux-image-5.15.0-91-generic"}) {
		t.Errorf("the old kernel should be checked under its source package: %+v", linux)
	}
	if result.Updatable != 2 || result.FixAvailable != 2 || result.NoFixYet != 1 || result.Counts.Exploited != 1 {
		t.Errorf("updatable %d, fixable %d, unfixed %d, exploited %d", result.Updatable, result.FixAvailable, result.NoFixYet, result.Counts.Exploited)
	}
	if result.Packages[0].Name != "curl" {
		t.Errorf("the exploited package should come first: %s", result.Packages[0].Name)
	}
	for _, text := range []string{"no fix released yet", "not from Ubuntu 22.04's archive", "check_component", "libssl1.1, from Ubuntu 20.04"} {
		if !strings.Contains(result.Reason, text) {
			t.Errorf("reason should mention %q: %s", text, result.Reason)
		}
	}

	// The index is downloaded once a day, not once a call.
	before := f.indexFetches.Load()
	client.CheckOSPackages(context.Background(), Distro{Family: FamilyUbuntu, Version: "22.04", Codename: "jammy"}, []OSPackage{{"curl", "7.81.0-1ubuntu1.30"}})
	if f.indexFetches.Load() != before {
		t.Error("the package index was downloaded again")
	}
}

func TestRedHatPackagesNeedTheirEpochAndTheirOwnBuildKind(t *testing.T) {
	f := &osFake{t: t}
	result := f.client().CheckOSPackages(context.Background(), Distro{Family: FamilyRHEL, Version: "9.4"}, []OSPackage{
		{"openssl", "3.0.7-24.el9"}, // given without its epoch
		{"nginx", "1:1.20.1-14.el9"},
	})
	if result.Status != StatusAffected {
		t.Fatalf("status = %q (%s)", result.Status, result.Reason)
	}
	wantEcosystems := []string{"Red Hat:enterprise_linux:9::baseos", "Red Hat:enterprise_linux:9::appstream", "Red Hat:enterprise_linux:9::crb"}
	if !reflect.DeepEqual(f.ecosystems, wantEcosystems) {
		t.Errorf("ecosystems asked = %v", f.ecosystems)
	}
	openssl := osEntry(t, result, "openssl")
	if openssl.Version != "1:3.0.7-24.el9" {
		t.Errorf("the epoch should be taken from the records: %q", openssl.Version)
	}
	if openssl.Advisories[0].Severity != "critical" {
		t.Errorf("a Red Hat record's severity comes from its CVSS vector: %+v", openssl.Advisories[0])
	}
	nginx := osEntry(t, result, "nginx")
	if nginx.Total != 1 || nginx.Advisories[0].ID != "RHSA-2026:0021" || nginx.Advisories[0].Severity != "low" {
		t.Errorf("the module stream's advisory must not apply to the default build: %+v", nginx)
	}
}

func TestCentOSIsNeverCleanAndUnreachableIndexIsUnknown(t *testing.T) {
	f := &osFake{t: t}
	centos := f.client().CheckOSPackages(context.Background(), Distro{Family: FamilyCentOS, Version: "7.9"}, []OSPackage{{"bash", "4.2.46-35.el7_9"}})
	if centos.Status != StatusUnknown || centos.Support.Status != SupportEnded || !strings.Contains(centos.Reason, "end of life") {
		t.Errorf("an end-of-life release with nothing found must be unknown: %q (%s)", centos.Status, centos.Reason)
	}
	if !reflect.DeepEqual(f.ecosystems, []string{"Red Hat:enterprise_linux:7::server"}) {
		t.Errorf("CentOS 7 is checked with RHEL 7's data: %v", f.ecosystems)
	}

	down := &osFake{t: t, indexDown: true}
	client := down.client()
	client.RetryDelays = nil
	result := client.CheckOSPackages(context.Background(), Distro{Family: FamilyUbuntu, Version: "22.04", Codename: "jammy"}, []OSPackage{{"curl", "7.81.0-1ubuntu1.30"}})
	if result.Status != StatusUnknown || result.Unresolved != 1 || !strings.Contains(result.Reason, "Do not treat this as safe") {
		t.Errorf("no index: %q (%s)", result.Status, result.Reason)
	}
}

func TestParseDistro(t *testing.T) {
	cases := map[string]Distro{
		"Ubuntu 22.04":                  {FamilyUbuntu, "22.04", "jammy"},
		"Ubuntu 24.4":                   {FamilyUbuntu, "24.04", "noble"}, // as Defender writes it
		"jammy":                         {FamilyUbuntu, "22.04", "jammy"},
		"debian-12":                     {FamilyDebian, "12", "bookworm"},
		"bookworm":                      {FamilyDebian, "12", "bookworm"},
		"RedHatEnterpriseLinux 9.9":     {FamilyRHEL, "9.9", ""},
		"rhel-10.3":                     {FamilyRHEL, "10.3", ""},
		"el8":                           {FamilyRHEL, "8", ""},
		"Red Hat Enterprise Linux 8.10": {FamilyRHEL, "8.10", ""},
		"CentOS 7.9":                    {FamilyCentOS, "7.9", ""},
	}
	for text, want := range cases {
		got, err := ParseDistro(text)
		if err != nil || got != want {
			t.Errorf("ParseDistro(%q) = %+v, %v; want %+v", text, got, err, want)
		}
	}
	for _, text := range []string{"", "windows 11", "ubuntu", "ubuntu 21.04", "rhel 6", "alpine 3.19"} {
		if _, err := ParseDistro(text); err == nil {
			t.Errorf("ParseDistro(%q) should fail", text)
		}
	}
	rhel10 := Distro{Family: FamilyRHEL, Version: "10.2"}.ecosystems()
	if !reflect.DeepEqual(rhel10, []string{"Red Hat:enterprise_linux:10.0", "Red Hat:enterprise_linux:10.1", "Red Hat:enterprise_linux:10.2"}) {
		t.Errorf("RHEL 10.2 ecosystems = %v", rhel10)
	}
	if got := (Distro{Family: FamilyUbuntu, Version: "25.10", Codename: "questing"}).ecosystems(); !reflect.DeepEqual(got, []string{"Ubuntu:25.10"}) {
		t.Errorf("a non-LTS Ubuntu release = %v", got)
	}
}

func TestCVSS3Score(t *testing.T) {
	cases := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H": 8.1,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N": 6.4,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N": 5.5,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
	}
	for vector, want := range cases {
		if got, ok := cvss3Score(vector); !ok || got != want {
			t.Errorf("cvss3Score(%s) = %v, %v; want %v", vector, got, ok, want)
		}
	}
	for _, vector := range []string{"", "AV:N/AC:L", "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H"} {
		if _, ok := cvss3Score(vector); ok {
			t.Errorf("cvss3Score(%q) should not score", vector)
		}
	}
}

func TestSameBuildKind(t *testing.T) {
	cases := []struct {
		installed, fixed string
		same             bool
	}{
		{"1:1.20.1-14.el9", "1:1.20.1-14.el9_2.1", true},
		{"1:1.20.1-14.el9", "1:1.22.1-5.module+el9.3.0+20438+032561a0", false},
		{"1:1.22.1-4.module+el9.2.0+18000+aaaa", "1:1.22.1-5.module+el9.3.0+20438+032561a0", true},
		{"1:1.24.0-1.module+el9.4.0+1+bbbb", "1:1.22.1-5.module+el9.3.0+20438+032561a0", false},
	}
	for _, c := range cases {
		if got := sameBuildKind(c.installed, c.fixed); got != c.same {
			t.Errorf("sameBuildKind(%q, %q) = %v", c.installed, c.fixed, got)
		}
	}
}
