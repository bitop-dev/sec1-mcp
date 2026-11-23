package intel

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

// A Debian or Ubuntu server reports binary packages (libc6, bind9-host), but
// the distributions file advisories under the source package each was built
// from (glibc, bind9). The archive's package index says which is which, so
// it is downloaded once a day per release and kept in memory.

const (
	ttlDebIndex = 24 * time.Hour
	// ttlSourceOf is how long a single binary-to-source answer from Launchpad
	// or Debian's snapshot archive is kept. A published build never changes.
	ttlSourceOf = 7 * 24 * time.Hour
	// maxSourceLookups caps the per-call lookups for binaries the index did
	// not settle, so one unusual server cannot exhaust the deadline.
	maxSourceLookups = 60
)

// debBinary is what the index knows about one binary package.
type debBinary struct {
	source string
	// sourceVersion maps a binary version to its source version, for the
	// builds whose versions differ (signed boot packages, rebuilds).
	sourceVersion map[string]string
	// differs is true when any build of this binary has a source version of
	// its own, so a build missing from the index cannot be assumed to match.
	differs bool
}

type debIndex struct {
	binaries map[string]*debBinary
	files    int
}

// sourceOf says which source package and version a binary build came from.
// settled is false when the index cannot say for this exact build.
func (ix *debIndex) sourceOf(name, version string) (source, sourceVersion string, known, settled bool) {
	entry, found := ix.binaries[name]
	if !found {
		return "", "", false, false
	}
	if mapped, ok := entry.sourceVersion[version]; ok {
		return entry.source, mapped, true, true
	}
	if entry.differs {
		return entry.source, "", true, false
	}
	return entry.source, version, true, true
}

// indexFiles lists the package index files for a release. The first is
// required; the others are read when they exist.
func (c *Client) indexFiles(d Distro) []string {
	var files []string
	switch d.Family {
	case FamilyUbuntu:
		for _, pocket := range []string{d.Codename, d.Codename + "-updates", d.Codename + "-security"} {
			for _, component := range []string{"main", "universe", "restricted", "multiverse"} {
				files = append(files, fmt.Sprintf("%s/dists/%s/%s/binary-amd64/Packages.gz", c.Endpoints.UbuntuArchive, pocket, component))
			}
		}
	case FamilyDebian:
		// The updates and security pockets publish only xz indexes. They add
		// newer builds of packages the release already has, under the same
		// source names, so the release's own index is enough.
		for _, component := range []string{"main", "contrib", "non-free", "non-free-firmware"} {
			files = append(files, fmt.Sprintf("%s/dists/%s/%s/binary-amd64/Packages.gz", c.Endpoints.DebianArchive, d.Codename, component))
		}
	}
	return files
}

// debIndexFor returns the release's index, downloading it when it is
// missing or a day old. Concurrent callers for one release wait for a single
// download.
func (c *Client) debIndexFor(ctx context.Context, d Distro) (*debIndex, error) {
	c.debMu.Lock()
	if c.debIndexes == nil {
		c.debIndexes = map[string]*debIndexSlot{}
	}
	slot := c.debIndexes[d.Codename]
	if slot == nil {
		slot = &debIndexSlot{}
		c.debIndexes[d.Codename] = slot
	}
	c.debMu.Unlock()

	slot.mu.Lock()
	defer slot.mu.Unlock()
	if slot.index != nil && time.Since(slot.at) < ttlDebIndex {
		return slot.index, nil
	}
	index, err := c.downloadDebIndex(ctx, d)
	if err != nil {
		if slot.index != nil {
			// A day-old index is still right about nearly every package.
			return slot.index, nil
		}
		return nil, err
	}
	slot.index, slot.at = index, time.Now()
	return index, nil
}

type debIndexSlot struct {
	mu    sync.Mutex
	at    time.Time
	index *debIndex
}

func (c *Client) downloadDebIndex(ctx context.Context, d Distro) (*debIndex, error) {
	files := c.indexFiles(d)
	if len(files) == 0 {
		return nil, fmt.Errorf("%s has no package index", d.Name())
	}
	bodies := make([][]byte, len(files))
	errs := make([]error, len(files))
	var wait sync.WaitGroup
	slots := make(chan struct{}, 4)
	for i, file := range files {
		wait.Add(1)
		go func() {
			defer wait.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			bodies[i], _, errs[i] = c.raw(ctx, request{url: file, headers: map[string]string{"Accept": "*/*"}}, nil)
		}()
	}
	wait.Wait()
	if errs[0] != nil {
		return nil, fmt.Errorf("the %s package index could not be downloaded: %w", d.Name(), errs[0])
	}

	index := &debIndex{binaries: map[string]*debBinary{}}
	for i, body := range bodies {
		var status *statusError
		switch {
		case errs[i] != nil && errors.As(errs[i], &status) && status.Code == 404:
			continue // a pocket or component this release does not have
		case errs[i] != nil:
			return nil, fmt.Errorf("the %s package index could not be downloaded: %w", d.Name(), errs[i])
		}
		if err := index.read(body); err != nil {
			return nil, fmt.Errorf("the %s package index could not be read: %w", d.Name(), err)
		}
		index.files++
	}
	return index, nil
}

// read adds one gzip-compressed Packages file to the index.
func (ix *debIndex) read(compressed []byte) error {
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return err
	}
	defer reader.Close()
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
	var name, version, source string
	flush := func() {
		if name != "" && version != "" {
			ix.add(name, version, source)
		}
		name, version, source = "", "", ""
	}
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "Package: "):
			name = strings.TrimSpace(line[len("Package: "):])
		case strings.HasPrefix(line, "Version: "):
			version = strings.TrimSpace(line[len("Version: "):])
		case strings.HasPrefix(line, "Source: "):
			source = strings.TrimSpace(line[len("Source: "):])
		}
	}
	flush()
	return scanner.Err()
}

// add records one build. Its Source field is absent when the source is
// named like the binary, "name" when only the name differs, and
// "name (version)" when the version differs too.
func (ix *debIndex) add(name, version, sourceField string) {
	source, sourceVersion := name, version
	if sourceField != "" {
		source = sourceField
		if open := strings.Index(sourceField, " ("); open > 0 && strings.HasSuffix(sourceField, ")") {
			source = sourceField[:open]
			sourceVersion = sourceField[open+2 : len(sourceField)-1]
		}
	}
	entry := ix.binaries[name]
	if entry == nil {
		entry = &debBinary{source: source}
		ix.binaries[name] = entry
	}
	if sourceVersion != version {
		if entry.sourceVersion == nil {
			entry.sourceVersion = map[string]string{}
		}
		entry.sourceVersion[version] = sourceVersion
		entry.differs = true
	}
}

// lookupSource asks the distribution's archive service which source package
// built one binary build, for the builds the index could not settle: older
// builds since replaced, and builds for other architectures. found is false
// when the archive has never published that build. release names the
// release it was published for, when that is known and is not d's own: a
// package left over from an older release, which gets no updates on this one.
func (c *Client) lookupSource(ctx context.Context, d Distro, name, version string) (source, sourceVersion, release string, found bool, err error) {
	switch d.Family {
	case FamilyUbuntu:
		type entries struct {
			Entries []struct {
				Source  string `json:"source_package_name"`
				Version string `json:"source_package_version"`
				Series  string `json:"distro_arch_series_link"`
			} `json:"entries"`
		}
		ask := func(series string) (entries, error) {
			query := url.Values{
				"ws.op": {"getPublishedBinaries"}, "binary_name": {name}, "version": {version},
				"exact_match": {"true"}, "ws.size": {"1"},
			}
			if series != "" {
				query.Set("distro_arch_series", c.Endpoints.Launchpad+"/ubuntu/"+series+"/amd64")
			}
			var answer entries
			_, err := c.fetch(ctx, request{url: c.Endpoints.Launchpad + "/ubuntu/+archive/primary?" + query.Encode(), ttl: ttlSourceOf}, &answer)
			return answer, err
		}
		// First in the server's own release. A build published only for
		// another release must not be compared with this release's fixes.
		own, err := ask(d.Codename)
		if err != nil {
			return "", "", "", false, err
		}
		if len(own.Entries) > 0 {
			return own.Entries[0].Source, own.Entries[0].Version, "", true, nil
		}
		any, err := ask("")
		if err != nil {
			return "", "", "", false, err
		}
		if len(any.Entries) == 0 {
			return "", "", "", false, nil
		}
		// ".../ubuntu/focal/amd64"
		parts := strings.Split(strings.TrimRight(any.Entries[0].Series, "/"), "/")
		release = "another release"
		if len(parts) >= 2 {
			release = parts[len(parts)-2]
			for number, codename := range ubuntuCodenames {
				if codename == release {
					release = "Ubuntu " + number
				}
			}
		}
		return any.Entries[0].Source, any.Entries[0].Version, release, true, nil
	case FamilyDebian:
		var answer struct {
			Result []struct {
				BinaryVersion string `json:"binary_version"`
				Source        string `json:"source"`
				Version       string `json:"version"`
			} `json:"result"`
		}
		var status *statusError
		if _, err := c.fetch(ctx, request{url: c.Endpoints.DebianSnapshot + "/mr/binary/" + url.PathEscape(name) + "/", ttl: ttlSourceOf}, &answer); err != nil {
			if errors.As(err, &status) && status.Code == 404 {
				return "", "", "", false, nil
			}
			return "", "", "", false, err
		}
		for _, build := range answer.Result {
			if build.BinaryVersion == version {
				return build.Source, build.Version, "", true, nil
			}
		}
		return "", "", "", false, nil
	}
	return "", "", "", false, nil
}
